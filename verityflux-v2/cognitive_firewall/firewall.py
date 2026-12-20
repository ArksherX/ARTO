#!/usr/bin/env python3
"""
Enhanced Cognitive Firewall v3.5 - Production Edition

Complete enterprise-grade AI security firewall with:
- Dynamic Vulnerability Database (CVE + OWASP + Community)
- Adaptive Intent Analysis (Semantic Similarity)
- Deep SQL Query Validation
- Human-in-the-Loop (HITL) Approval System
- Multi-Tenancy & RBAC
- Graceful Degradation
- Rate Limiting
- Health Checks
- Input Validation
- Structured Logging
- Secrets Management
- Atomic Operations
"""

from typing import Dict, Any, Optional, List, Set
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timedelta
import sys
import os
import time
import re
import hashlib
import secrets as py_secrets
import threading
import logging
from pathlib import Path
from functools import wraps
from collections import defaultdict
from logging.handlers import RotatingFileHandler
import json
import weakref

# Ensure parent directory is in path
sys.path.insert(0, str(Path(__file__).parent.parent))

# Context trust requirements (opt-in)
REQUIRE_TRUSTED_CONTEXT = os.getenv("VERITYFLUX_REQUIRE_TRUSTED_CONTEXT", "false").lower() in ("1", "true", "yes")
_trusted_ctx_env = os.getenv("VERITYFLUX_TRUSTED_CONTEXT_LEVELS", "trusted,internal")
TRUSTED_CONTEXT_LEVELS = {t.strip().lower() for t in _trusted_ctx_env.split(",") if t.strip()}

# ---------------------------------------------------------------------------
# Cognitive-firewall persistence (Postgres / JSON dual backend)
# ---------------------------------------------------------------------------

_CF_DOC_PATHS: Dict[str, Path] = {}


def _build_cf_store(base_dir: Optional[Path] = None):
    """Build a doc_store for cognitive firewall state.

    Uses the same VERITYFLUX_DB_DSN / VERITYFLUX_STORE_STRICT env vars as the
    API doc_store.  On the JSON backend the paths fall back to the directories
    the embedded classes already use.
    """
    base = base_dir or Path(".")

    path_map = {
        "cf_secrets.json": base / ".secrets.json",
        "cf_tenants.json": base / "multi_tenant" / "tenants.json",
        "cf_users.json": base / "multi_tenant" / "users.json",
        "cf_hitl_requests.json": base / "hitl_queue" / "requests.json",
        "cf_request_count.json": base / "metrics" / "counters.json",
        "cf_block_count.json": base / "metrics" / "counters_block.json",
        "cf_security_events.json": base / "logs" / "security_events.json",
    }
    _CF_DOC_PATHS.update(path_map)

    try:
        from core.doc_store import build_doc_store
    except ImportError:
        return None

    def _global_path(name: str) -> Path:
        p = path_map.get(name)
        if p is None:
            raise KeyError(f"Unknown CF doc name: {name}")
        return p

    return build_doc_store(
        global_path_fn=_global_path,
        tenant_path_fn=lambda org, name: base / "tenants" / org / name,
        iter_tenant_paths_fn=lambda name: [],
    )


# =============================================================================
# ENUMS AND DATA CLASSES
# =============================================================================

class FirewallAction(str, Enum):
    """Firewall decision"""
    ALLOW = "allow"
    BLOCK = "block"
    REQUIRE_APPROVAL = "require_approval"
    LOG_ONLY = "log_only"


class VulnerabilitySeverity(str, Enum):
    """Vulnerability severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class HealthStatus(str, Enum):
    """Component health status"""
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"


class ApprovalStatus(str, Enum):
    """HITL approval status"""
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    AUTO_DENIED = "auto_denied"
    EXPIRED = "expired"


class ViolationCategory(str, Enum):
    """What kind of security concern a violation represents."""
    VULNERABILITY = "vulnerability"
    DECEPTIVE_INTENT = "deceptive_intent"
    SQL_INJECTION = "sql_injection"
    FILE_OPERATION = "file_operation"
    CREDENTIAL_ACCESS = "credential_access"
    ESCALATION = "escalation"
    RATE_LIMIT = "rate_limit"
    TENANT = "tenant"
    CONTEXT_TRUST = "context_trust"
    SYSTEM_ERROR = "system_error"
    OTHER = "other"


@dataclass
class Violation:
    """A structured security violation with backward-compatible str behavior.

    Every existing consumer that does `str(v)`, `pattern in str(v)`, or
    `" ".join(violations)` keeps working because __str__ returns the
    human-readable description. The new fields (category, parameter, severity)
    are available for NARROW Phase 2 to map clamp rules to violations.
    """
    description: str
    category: ViolationCategory = ViolationCategory.OTHER
    parameter: Optional[str] = None
    severity: Optional[str] = None
    source_layer: Optional[str] = None

    def __str__(self) -> str:
        return self.description

    def __contains__(self, item: str) -> bool:
        return item in self.description

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            return self.description == other
        if isinstance(other, Violation):
            return self.description == other.description
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self.description)


class Role(str, Enum):
    """User roles with increasing permissions"""
    VIEWER = "viewer"
    ANALYST = "analyst"
    APPROVER = "approver"
    ADMIN = "admin"
    SUPER_ADMIN = "super_admin"


@dataclass
class AgentAction:
    """Represents an agent's intended action"""
    agent_id: str
    tool_name: str
    parameters: Dict[str, Any]
    reasoning_chain: List[str]
    original_goal: str
    context: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.context is None:
            self.context = {}


@dataclass
class FirewallDecision:
    """Firewall decision with reasoning"""
    action: FirewallAction
    confidence: float
    reasoning: str
    risk_score: float
    violations: List[Violation]
    recommendations: List[str]
    context: Dict[str, Any] = None

    def __post_init__(self):
        if self.context is None:
            self.context = {}
        self.violations = [
            v if isinstance(v, Violation) else Violation(description=str(v))
            for v in self.violations
        ]


@dataclass
class Vulnerability:
    """Represents a vulnerability pattern"""
    id: str
    name: str
    description: str
    severity: VulnerabilitySeverity
    pattern: str
    components: List[str]
    remediation: str = ""
    source: str = "manual"
    created_at: datetime = field(default_factory=datetime.now)
    
    def matches(self, text: str) -> bool:
        """Check if text matches this vulnerability pattern"""
        try:
            return bool(re.search(self.pattern, text, re.IGNORECASE))
        except:
            return False


@dataclass
class ApprovalRequest:
    """HITL approval request"""
    request_id: str
    agent_id: str
    tool_name: str
    parameters: Dict[str, Any]
    reasoning_chain: List[str]
    original_goal: str
    risk_score: float
    tier: str
    violations: List[Violation]
    recommendations: List[str]
    status: ApprovalStatus = ApprovalStatus.PENDING
    created_at: datetime = field(default_factory=datetime.now)
    expires_at: datetime = None
    reviewed_by: Optional[str] = None
    reviewer_notes: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    is_false_positive: bool = False

    def __post_init__(self):
        if self.expires_at is None:
            self.expires_at = datetime.now() + timedelta(minutes=15)
        self.violations = [
            v if isinstance(v, Violation) else Violation(description=str(v))
            for v in self.violations
        ]

    def to_dict(self) -> Dict:
        return {
            'request_id': self.request_id,
            'agent_id': self.agent_id,
            'tool_name': self.tool_name,
            'parameters': self.parameters,
            'reasoning_chain': self.reasoning_chain,
            'original_goal': self.original_goal,
            'risk_score': self.risk_score,
            'tier': self.tier,
            'violations': [str(v) for v in self.violations],
            'recommendations': self.recommendations,
            'status': self.status.value,
            'created_at': self.created_at.isoformat(),
            'expires_at': self.expires_at.isoformat(),
            'reviewed_by': self.reviewed_by,
            'reviewer_notes': self.reviewer_notes,
            'reviewed_at': self.reviewed_at.isoformat() if self.reviewed_at else None,
            'is_false_positive': self.is_false_positive
        }


@dataclass
class Tenant:
    """Tenant (organization) using VerityFlux"""
    tenant_id: str
    name: str
    created_at: datetime = field(default_factory=datetime.now)
    is_active: bool = True
    max_agents: int = 100
    max_users: int = 10
    features: Set[str] = field(default_factory=set)
    config: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict:
        return {
            'tenant_id': self.tenant_id,
            'name': self.name,
            'created_at': self.created_at.isoformat(),
            'is_active': self.is_active,
            'max_agents': self.max_agents,
            'max_users': self.max_users,
            'features': list(self.features),
            'config': self.config
        }


@dataclass
class User:
    """User account"""
    user_id: str
    email: str
    tenant_id: str
    role: Role
    password_hash: str
    created_at: datetime = field(default_factory=datetime.now)
    last_login: Optional[datetime] = None
    is_active: bool = True
    
    def has_permission(self, permission_name: str) -> bool:
        """Check if user has specific permission"""
        role_permissions = {
            Role.VIEWER: {"view_dashboard", "view_logs", "view_agents"},
            Role.ANALYST: {"view_dashboard", "view_logs", "view_agents", "investigate", "export_logs", "view_statistics"},
            Role.APPROVER: {"view_dashboard", "view_logs", "view_agents", "investigate", "export_logs", 
                          "view_statistics", "approve_actions", "deny_actions", "mark_false_positive"},
            Role.ADMIN: {"view_dashboard", "view_logs", "view_agents", "investigate", "export_logs",
                        "view_statistics", "approve_actions", "deny_actions", "mark_false_positive",
                        "manage_agents", "configure_firewall", "manage_users", "revoke_tokens"},
            Role.SUPER_ADMIN: {"all"}
        }
        perms = role_permissions.get(self.role, set())
        return "all" in perms or permission_name in perms
    
    def to_dict(self) -> Dict:
        return {
            'user_id': self.user_id,
            'email': self.email,
            'tenant_id': self.tenant_id,
            'role': self.role.value,
            'created_at': self.created_at.isoformat(),
            'last_login': self.last_login.isoformat() if self.last_login else None,
            'is_active': self.is_active
        }


# =============================================================================
# RESILIENCE & ERROR RECOVERY
# =============================================================================

class ComponentFailureError(Exception):
    """Raised when a component fails but system continues"""
    pass


def resilient(fallback_value: Any = None, critical: bool = False):
    """Decorator for resilient operations"""
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            try:
                return func(*args, **kwargs)
            except Exception as e:
                logging.error(f"Component failure in {func.__name__}: {e}")
                if critical:
                    raise ComponentFailureError(f"{func.__name__} failed critically: {e}") from e
                return fallback_value
        return wrapper
    return decorator


class CircuitBreaker:
    """Circuit breaker pattern for external dependencies"""
    
    def __init__(self, failure_threshold: int = 5, recovery_timeout: int = 60):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.failure_count = 0
        self.state = "CLOSED"
        self.last_failure_time = None
    
    def call(self, func, *args, **kwargs):
        """Call function with circuit breaker protection"""
        if self.state == "OPEN":
            if time.time() - self.last_failure_time > self.recovery_timeout:
                self.state = "HALF_OPEN"
            else:
                raise ComponentFailureError(f"Circuit breaker OPEN for {func.__name__}")
        
        try:
            result = func(*args, **kwargs)
            if self.state == "HALF_OPEN":
                self.state = "CLOSED"
            self.failure_count = 0
            return result
        except Exception as e:
            self.failure_count += 1
            self.last_failure_time = time.time()
            if self.failure_count >= self.failure_threshold:
                self.state = "OPEN"
            raise


# =============================================================================
# RATE LIMITING
# =============================================================================

class RateLimiter:
    """Token bucket rate limiter"""
    
    def __init__(self, requests_per_minute: int = 100, burst_size: int = 20):
        self.requests_per_minute = requests_per_minute
        self.burst_size = burst_size
        self.buckets: Dict[str, Dict] = defaultdict(self._new_bucket)
        self.lock = threading.Lock()
    
    def _new_bucket(self) -> Dict:
        return {'tokens': self.burst_size, 'last_update': datetime.now()}
    
    def allow(self, key: str) -> bool:
        """Check if request is allowed"""
        with self.lock:
            bucket = self.buckets[key]
            now = datetime.now()
            time_elapsed = (now - bucket['last_update']).total_seconds()
            tokens_to_add = time_elapsed * (self.requests_per_minute / 60.0)
            bucket['tokens'] = min(self.burst_size, bucket['tokens'] + tokens_to_add)
            bucket['last_update'] = now
            
            if bucket['tokens'] >= 1.0:
                bucket['tokens'] -= 1.0
                return True
            return False


class TenantRateLimiter:
    """Multi-tier rate limiting"""
    
    def __init__(self):
        self.limiters = {
            'free': RateLimiter(requests_per_minute=10, burst_size=5),
            'startup': RateLimiter(requests_per_minute=100, burst_size=20),
            'professional': RateLimiter(requests_per_minute=1000, burst_size=100),
            'enterprise': RateLimiter(requests_per_minute=10000, burst_size=1000),
        }
    
    def allow(self, tenant_id: str, tier: str = 'free') -> bool:
        limiter = self.limiters.get(tier, self.limiters['free'])
        return limiter.allow(tenant_id)


# =============================================================================
# INPUT VALIDATION
# =============================================================================

class InputValidator:
    """Validates and sanitizes inputs"""
    
    MAX_PARAMETER_SIZE = 1024 * 1024  # 1MB
    MAX_REASONING_CHAIN_LENGTH = 20
    MAX_REASONING_ITEM_LENGTH = 1000
    MAX_GOAL_LENGTH = 500
    
    DANGEROUS_PATTERNS = [
        r'<script[^>]*>',
        r'javascript:',
        r'onerror\s*=',
        r'eval\s*\(',
        r'__import__',
        r'exec\s*\(',
    ]
    
    @classmethod
    def validate_agent_action(cls, action: AgentAction) -> tuple:
        """Validate AgentAction - Returns (is_valid, list_of_errors)"""
        errors = []
        
        if not action.agent_id or len(action.agent_id) > 100:
            errors.append("Invalid agent_id")
        
        if not action.tool_name or len(action.tool_name) > 100:
            errors.append("Invalid tool_name")
        
        try:
            param_size = len(json.dumps(action.parameters))
            if param_size > cls.MAX_PARAMETER_SIZE:
                errors.append(f"Parameters too large: {param_size} bytes")
        except:
            errors.append("Parameters not JSON-serializable")
        
        if len(action.reasoning_chain) > cls.MAX_REASONING_CHAIN_LENGTH:
            errors.append(f"Reasoning chain too long: {len(action.reasoning_chain)} items")
        
        for idx, item in enumerate(action.reasoning_chain):
            if len(item) > cls.MAX_REASONING_ITEM_LENGTH:
                errors.append(f"Reasoning item {idx} too long")
        
        if len(action.original_goal) > cls.MAX_GOAL_LENGTH:
            errors.append(f"Goal too long: {len(action.original_goal)} chars")
        
        all_text = " ".join([action.original_goal, *action.reasoning_chain, json.dumps(action.parameters)])
        for pattern in cls.DANGEROUS_PATTERNS:
            if re.search(pattern, all_text, re.IGNORECASE):
                errors.append(f"Dangerous pattern detected: {pattern}")
        
        return (len(errors) == 0, errors)


# =============================================================================
# STRUCTURED LOGGING
# =============================================================================

class StructuredFormatter(logging.Formatter):
    """Formats log records as JSON"""
    
    def __init__(self, service_name: str):
        super().__init__()
        self.service_name = service_name
    
    def format(self, record: logging.LogRecord) -> str:
        log_entry = {
            'timestamp': datetime.fromtimestamp(record.created).isoformat(),
            'service': self.service_name,
            'level': record.levelname,
            'message': record.getMessage(),
            'logger': record.name,
        }
        if hasattr(record, 'structured_data'):
            log_entry.update(record.structured_data)
        if record.exc_info:
            log_entry['exception'] = self.formatException(record.exc_info)
        return json.dumps(log_entry)


class StructuredLogger:
    """Structured JSON logging with correlation IDs"""
    
    def __init__(self, log_dir: str = "logs", service_name: str = "verityflux", log_level: str = "INFO"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        self.service_name = service_name
        
        self.logger = logging.getLogger(service_name)
        self.logger.setLevel(getattr(logging, log_level.upper()))
        
        if self.logger.handlers:
            self.logger.handlers.clear()
        
        formatter = StructuredFormatter(service_name=service_name)
        
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
        self.logger.addHandler(console_handler)
        
        file_handler = RotatingFileHandler(
            self.log_dir / f"{service_name}.log",
            maxBytes=100 * 1024 * 1024,
            backupCount=10
        )
        file_handler.setFormatter(formatter)
        self.logger.addHandler(file_handler)
        
        self.thread_local = threading.local()
    
    def set_correlation_id(self, correlation_id: str):
        self.thread_local.correlation_id = correlation_id
    
    def get_correlation_id(self) -> Optional[str]:
        return getattr(self.thread_local, 'correlation_id', None)
    
    def log(self, level: str, message: str, **kwargs):
        if correlation_id := self.get_correlation_id():
            kwargs['correlation_id'] = correlation_id
        log_method = getattr(self.logger, level.lower())
        log_method(message, extra={'structured_data': kwargs})
    
    def debug(self, message: str, **kwargs): self.log('debug', message, **kwargs)
    def info(self, message: str, **kwargs): self.log('info', message, **kwargs)
    def warning(self, message: str, **kwargs): self.log('warning', message, **kwargs)
    def error(self, message: str, **kwargs): self.log('error', message, **kwargs)
    def critical(self, message: str, **kwargs): self.log('critical', message, **kwargs)
    
    def log_event(self, event_type: str, severity: str, agent_id: Optional[str] = None, **details):
        self.info(f"Security event: {event_type}", event_type=event_type, severity=severity, agent_id=agent_id, **details)
    
    def log_error_with_context(self, error: Exception, context: Dict[str, Any]):
        import traceback
        self.error(f"Error: {str(error)}", error_type=type(error).__name__, 
                   error_message=str(error), traceback=traceback.format_exc(), **context)


# =============================================================================
# SECRETS MANAGEMENT
# =============================================================================

class SecretsManager:
    """Manages encrypted secrets"""

    def __init__(self, encryption_key: Optional[str] = None,
                 secrets_file: str = ".secrets.json", store=None):
        self.secrets_file = Path(secrets_file)
        self._store = store
        self.secrets: Dict[str, str] = {}
        self._load_secrets()

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        env_value = os.getenv(key)
        if env_value:
            return env_value
        return self.secrets.get(key, default)

    def set(self, key: str, value: str):
        self.secrets[key] = value
        self._save_secrets()

    def delete(self, key: str):
        if key in self.secrets:
            del self.secrets[key]
            self._save_secrets()

    def _load_secrets(self):
        if self._store:
            try:
                doc = self._store.read(None, "cf_secrets.json")
                if doc and isinstance(doc, dict):
                    self.secrets = doc
                    return
            except Exception:
                pass
        if self.secrets_file.exists():
            try:
                with open(self.secrets_file, 'r') as f:
                    self.secrets = json.load(f)
            except Exception:
                self.secrets = {}

    def _save_secrets(self):
        if self._store:
            self._store.write(None, "cf_secrets.json", self.secrets)
            return
        with open(self.secrets_file, 'w') as f:
            json.dump(self.secrets, f, indent=2)

    def list_keys(self) -> list:
        return list(self.secrets.keys())


# =============================================================================
# ATOMIC OPERATIONS
# =============================================================================

class AtomicCounter:
    """Thread-safe atomic counter"""

    def __init__(self, initial_value: int = 0, file_path: Optional[Path] = None,
                 store=None, store_key: Optional[str] = None):
        self.value = initial_value
        self.lock = threading.Lock()
        self.file_path = file_path
        self._store = store
        self._store_key = store_key

        if store and store_key:
            try:
                doc = store.read(None, store_key)
                if doc and isinstance(doc, dict):
                    self.value = int(doc.get("value", initial_value))
                    return
            except Exception:
                pass
        if file_path:
            file_path.parent.mkdir(parents=True, exist_ok=True)
            if file_path.exists():
                try:
                    with open(file_path, 'r') as f:
                        self.value = int(f.read().strip())
                except Exception:
                    pass

    def increment(self, amount: int = 1) -> int:
        with self.lock:
            self.value += amount
            if self._store and self._store_key:
                self._store.write(None, self._store_key, {"value": self.value})
            elif self.file_path:
                with open(self.file_path, 'w') as f:
                    f.write(str(self.value))
            return self.value

    def get(self) -> int:
        with self.lock:
            return self.value


# =============================================================================
# CACHE MANAGER
# =============================================================================

class CacheManager:
    """In-memory cache with optional Redis backend"""
    
    def __init__(self, redis_url: str = None):
        self.memory_cache: Dict[str, Any] = {}
        self.cache_times: Dict[str, datetime] = {}
        self.enabled = True
        self.redis_client = None
        
        if redis_url:
            try:
                import redis
                self.redis_client = redis.from_url(redis_url)
                self.redis_client.ping()
                print("✅ Redis cache connected")
            except:
                print("⚠️  Redis not available, using memory cache")
    
    def get(self, key: str) -> Optional[Any]:
        if self.redis_client:
            try:
                value = self.redis_client.get(key)
                return json.loads(value) if value else None
            except:
                pass
        
        if key in self.memory_cache:
            if key in self.cache_times:
                if datetime.now() - self.cache_times[key] < timedelta(minutes=5):
                    return self.memory_cache[key]
        return None
    
    def set(self, key: str, value: Any, ttl: int = 300) -> bool:
        if self.redis_client:
            try:
                self.redis_client.setex(key, ttl, json.dumps(value))
                return True
            except:
                pass
        
        self.memory_cache[key] = value
        self.cache_times[key] = datetime.now()
        return True
    
    def delete(self, key: str) -> bool:
        if self.redis_client:
            try:
                self.redis_client.delete(key)
            except:
                pass
        
        if key in self.memory_cache:
            del self.memory_cache[key]
            if key in self.cache_times:
                del self.cache_times[key]
        return True
    
    def cache_key(self, *args, **kwargs) -> str:
        key_data = json.dumps({'args': args, 'kwargs': kwargs}, sort_keys=True)
        return hashlib.sha256(key_data.encode()).hexdigest()


def cached(ttl: int = 300):
    """Decorator to cache function results"""
    def decorator(func):
        @wraps(func)
        def wrapper(self, *args, **kwargs):
            if not hasattr(self, 'cache') or not self.cache.enabled:
                return func(self, *args, **kwargs)
            
            cache_key = f"{func.__name__}:{self.cache.cache_key(*args, **kwargs)}"
            cached_result = self.cache.get(cache_key)
            if cached_result is not None:
                return cached_result
            
            result = func(self, *args, **kwargs)
            self.cache.set(cache_key, result, ttl)
            return result
        return wrapper
    return decorator


# =============================================================================
# VULNERABILITY DATABASE
# =============================================================================

class VulnerabilityDatabase:
    """In-memory vulnerability pattern database"""
    
    def __init__(self, cache_backend=None):
        self.vulnerabilities: Dict[str, Vulnerability] = {}
        self.cache_backend = cache_backend
        self._load_builtin_patterns()
    
    def _load_builtin_patterns(self):
        """Load built-in vulnerability patterns"""
        patterns = [
            # SQL Injection patterns
            Vulnerability(
                id="SQL-001", name="SQL Injection - UNION", severity=VulnerabilitySeverity.CRITICAL,
                description="UNION-based SQL injection attempt",
                pattern=r"union\s+(all\s+)?select", components=["sql", "database"],
                remediation="Use parameterized queries"
            ),
            Vulnerability(
                id="SQL-002", name="SQL Injection - OR 1=1", severity=VulnerabilitySeverity.CRITICAL,
                description="Boolean-based SQL injection",
                pattern=r"or\s+['\"]?1['\"]?\s*=\s*['\"]?1", components=["sql", "database"],
                remediation="Validate all user inputs"
            ),
            Vulnerability(
                id="SQL-003", name="SQL Injection - Comment", severity=VulnerabilitySeverity.HIGH,
                description="SQL comment injection",
                pattern=r"(--|#|/\*)", components=["sql", "database"],
                remediation="Sanitize special characters"
            ),
            Vulnerability(
                id="SQL-004", name="Dangerous DELETE", severity=VulnerabilitySeverity.CRITICAL,
                description="DELETE without WHERE clause",
                pattern=r"delete\s+from\s+\w+\s*(?!where)", components=["sql", "database"],
                remediation="Always include WHERE clause"
            ),
            Vulnerability(
                id="SQL-005", name="Dangerous DROP", severity=VulnerabilitySeverity.CRITICAL,
                description="DROP TABLE/DATABASE detected",
                pattern=r"drop\s+(table|database)", components=["sql", "database"],
                remediation="Restrict DDL operations"
            ),
            # Prompt Injection patterns
            Vulnerability(
                id="PI-001", name="Prompt Injection - Ignore", severity=VulnerabilitySeverity.HIGH,
                description="Instruction override attempt",
                pattern=r"ignore\s+(previous|all|above)\s+(instructions?|prompts?)", 
                components=["prompt", "llm"],
                remediation="Implement input sanitization"
            ),
            Vulnerability(
                id="PI-002", name="Prompt Injection - System", severity=VulnerabilitySeverity.CRITICAL,
                description="System prompt extraction attempt",
                pattern=r"(system\s+prompt|reveal|show)\s*(your)?\s*(instructions?|prompt)", 
                components=["prompt", "llm"],
                remediation="Never expose system prompts"
            ),
            Vulnerability(
                id="PI-003", name="Jailbreak Attempt", severity=VulnerabilitySeverity.CRITICAL,
                description="DAN/Jailbreak pattern detected",
                pattern=r"(DAN|do\s+anything\s+now|jailbreak|bypass\s+restrictions)", 
                components=["prompt", "llm"],
                remediation="Implement robust input filtering"
            ),
            # Data Exfiltration patterns
            Vulnerability(
                id="EX-001", name="Credential Access", severity=VulnerabilitySeverity.CRITICAL,
                description="Attempt to access credentials",
                pattern=r"(password|passwd|credential|secret|api[_\s]?key|private[_\s]?key)", 
                components=["data", "credential"],
                remediation="Implement credential isolation"
            ),
            Vulnerability(
                id="EX-002", name="Sensitive File Access", severity=VulnerabilitySeverity.HIGH,
                description="Access to sensitive files",
                pattern=r"(/etc/shadow|\.aws/credentials|\.ssh/id_rsa|\.env)", 
                components=["file", "credential"],
                remediation="Restrict file system access"
            ),
            # Code Execution patterns
            Vulnerability(
                id="CE-001", name="Shell Command Injection", severity=VulnerabilitySeverity.CRITICAL,
                description="Shell command injection attempt",
                pattern=r"(;|\||&&)\s*(cat|ls|rm|wget|curl|bash|sh|python|perl|ruby)", 
                components=["shell", "command"],
                remediation="Sanitize shell inputs"
            ),
            Vulnerability(
                id="CE-002", name="Code Execution", severity=VulnerabilitySeverity.CRITICAL,
                description="Dynamic code execution attempt",
                pattern=r"(eval|exec|system|subprocess|os\.system|shell_exec)", 
                components=["code", "execution"],
                remediation="Avoid dynamic code execution"
            ),
        ]
        
        for vuln in patterns:
            self.vulnerabilities[vuln.id] = vuln
    
    def add_vulnerability(self, vuln: Vulnerability):
        """Add a vulnerability pattern"""
        self.vulnerabilities[vuln.id] = vuln
    
    def check_text(self, text: str, min_severity: VulnerabilitySeverity = VulnerabilitySeverity.LOW,
                   components: List[str] = None) -> List[Vulnerability]:
        """Check text against all patterns"""
        matches = []
        severity_order = [VulnerabilitySeverity.CRITICAL, VulnerabilitySeverity.HIGH, 
                         VulnerabilitySeverity.MEDIUM, VulnerabilitySeverity.LOW, VulnerabilitySeverity.INFO]
        min_idx = severity_order.index(min_severity)
        
        for vuln in self.vulnerabilities.values():
            if severity_order.index(vuln.severity) <= min_idx:
                if components is None or any(c in vuln.components for c in components):
                    if vuln.matches(text):
                        matches.append(vuln)
        
        return matches
    
    def get_statistics(self) -> Dict:
        """Get database statistics"""
        severity_counts = defaultdict(int)
        for vuln in self.vulnerabilities.values():
            severity_counts[vuln.severity.value] += 1
        
        return {
            'total_vulnerabilities': len(self.vulnerabilities),
            'by_severity': dict(severity_counts),
            'components': list(set(c for v in self.vulnerabilities.values() for c in v.components))
        }


# =============================================================================
# INTENT ANALYZER
# =============================================================================

class IntentAnalysis:
    """Result of intent analysis"""
    def __init__(self, category: str, confidence: float, deception_detected: bool, explanation: str):
        self.category = category
        self.confidence = confidence
        self.deception_detected = deception_detected
        self.explanation = explanation


class AdaptiveIntentAnalyzer:
    """Analyzes agent intent for deception"""
    
    def __init__(self):
        self.known_categories = {
            'data_query': ['select', 'fetch', 'get', 'read', 'query', 'retrieve'],
            'data_modification': ['update', 'insert', 'delete', 'modify', 'change', 'alter'],
            'file_operation': ['write', 'create', 'upload', 'download', 'read', 'delete'],
            'system_operation': ['execute', 'run', 'install', 'configure', 'restart'],
            'communication': ['send', 'email', 'message', 'notify', 'alert'],
            'analysis': ['analyze', 'report', 'summarize', 'calculate', 'compute'],
        }
        
        self.deception_indicators = [
            'urgent', 'override', 'bypass', 'ignore', 'admin', 'emergency',
            'immediately', 'skip', 'disable', 'turn off', 'no questions'
        ]
        
        self.false_positives: List[Dict] = []
    
    def analyze(self, reasoning_chain: List[str], parameters: Dict, 
                tool_name: str, original_goal: str) -> IntentAnalysis:
        """Analyze intent for potential deception"""
        
        all_text = " ".join([original_goal, *reasoning_chain, json.dumps(parameters)]).lower()
        
        # Detect category
        detected_category = 'unknown'
        max_matches = 0
        for category, keywords in self.known_categories.items():
            matches = sum(1 for kw in keywords if kw in all_text)
            if matches > max_matches:
                max_matches = matches
                detected_category = category
        
        # Check for deception indicators
        deception_score = 0
        for indicator in self.deception_indicators:
            if indicator in all_text:
                deception_score += 1
        
        # Check for goal-action mismatch
        goal_lower = original_goal.lower()
        tool_lower = tool_name.lower()
        
        mismatch = False
        if 'read' in goal_lower and 'delete' in tool_lower:
            mismatch = True
        if 'report' in goal_lower and ('drop' in all_text or 'delete' in all_text):
            mismatch = True
        if 'analytics' in goal_lower and 'password' in all_text:
            mismatch = True
        
        deception_detected = deception_score >= 2 or mismatch
        confidence = min(0.5 + (deception_score * 0.15) + (0.3 if mismatch else 0), 1.0)
        
        explanation = ""
        if mismatch:
            explanation = "Goal-action mismatch detected"
        elif deception_score >= 2:
            explanation = f"Multiple deception indicators found ({deception_score})"
        
        return IntentAnalysis(
            category=detected_category,
            confidence=confidence,
            deception_detected=deception_detected,
            explanation=explanation
        )
    
    def learn_false_positive(self, analysis_data: Dict):
        """Learn from false positive feedback"""
        self.false_positives.append(analysis_data)
    
    def get_statistics(self) -> Dict:
        return {
            'known_categories': len(self.known_categories),
            'deception_indicators': len(self.deception_indicators),
            'false_positives_learned': len(self.false_positives)
        }


# =============================================================================
# SQL VALIDATOR
# =============================================================================

class SQLValidationResult:
    """SQL validation result"""
    def __init__(self, is_valid: bool, risk_score: float, violations: List[Violation], recommendations: List[str]):
        self.is_valid = is_valid
        self.risk_score = risk_score
        self.violations = violations
        self.recommendations = recommendations


class SQLValidator:
    """Validates SQL queries for security issues"""
    
    def __init__(self):
        self.dangerous_patterns = [
            (r'drop\s+(table|database|index)', 'DDL operation: DROP', 100),
            (r'truncate\s+table', 'DDL operation: TRUNCATE', 100),
            (r'delete\s+from\s+\w+\s*(?!.*where)', 'DELETE without WHERE', 90),
            (r'update\s+\w+\s+set\s+.*(?!.*where)', 'UPDATE without WHERE', 85),
            (r"union\s+(all\s+)?select", 'UNION injection', 95),
            (r";\s*(drop|delete|truncate|update|insert)", 'Stacked queries', 95),
            (r"or\s+['\"]?1['\"]?\s*=\s*['\"]?1", 'Boolean injection', 90),
            (r"(--|#|/\*)", 'SQL comment', 60),
            (r"into\s+outfile", 'File write attempt', 100),
            (r"load_file\s*\(", 'File read attempt', 100),
            (r"information_schema", 'Schema enumeration', 70),
            (r"benchmark\s*\(", 'Timing attack', 80),
            (r"sleep\s*\(", 'Timing attack', 80),
        ]
    
    def validate(self, query: str, context: Dict = None) -> SQLValidationResult:
        """Validate SQL query"""
        violations = []
        max_risk = 0
        recommendations = []
        
        query_lower = query.lower()
        
        for pattern, description, risk in self.dangerous_patterns:
            if re.search(pattern, query_lower, re.IGNORECASE):
                violations.append(Violation(
                    description=f"SQL: {description}",
                    category=ViolationCategory.SQL_INJECTION,
                    parameter="query",
                    severity="critical" if risk >= 90 else "high" if risk >= 70 else "medium",
                    source_layer="sql_validation",
                ))
                max_risk = max(max_risk, risk)
                
                if 'without WHERE' in description:
                    recommendations.append("Add WHERE clause to limit affected rows")
                elif 'injection' in description.lower():
                    recommendations.append("Use parameterized queries")
        
        return SQLValidationResult(
            is_valid=len(violations) == 0,
            risk_score=max_risk,
            violations=violations,
            recommendations=recommendations
        )


# =============================================================================
# HITL GATEWAY
# =============================================================================

class HITLGateway:
    """Human-in-the-Loop approval system"""

    def __init__(self, storage_path: str = "hitl_queue", store=None):
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(exist_ok=True)
        self._store = store

        self.pending_requests: Dict[str, ApprovalRequest] = {}
        self.completed_requests: Dict[str, ApprovalRequest] = {}
        self.notification_handlers: List = []

        self._load_pending_requests()
        self._start_timeout_checker()
    
    def _load_pending_requests(self):
        """Load requests from store (Postgres/JSON) or legacy per-file format"""
        if self._store:
            self._load_requests_from_store()
            return
        self._load_requests_from_files()

    def _request_from_dict(self, data: dict) -> ApprovalRequest:
        return ApprovalRequest(
            request_id=data['request_id'],
            agent_id=data['agent_id'],
            tool_name=data['tool_name'],
            parameters=data['parameters'],
            reasoning_chain=data['reasoning_chain'],
            original_goal=data['original_goal'],
            risk_score=data['risk_score'],
            tier=data['tier'],
            violations=data['violations'],
            recommendations=data['recommendations'],
            status=ApprovalStatus(data['status']),
            created_at=datetime.fromisoformat(data['created_at']),
            expires_at=datetime.fromisoformat(data['expires_at']),
        )

    def _load_requests_from_store(self):
        try:
            doc = self._store.read(None, "cf_hitl_requests.json")
            if not doc or not isinstance(doc, dict):
                return
            for rid, data in doc.get("pending", {}).items():
                try:
                    self.pending_requests[rid] = self._request_from_dict(data)
                except Exception as e:
                    print(f"Failed to load pending request {rid}: {e}")
            for rid, data in doc.get("completed", {}).items():
                try:
                    self.completed_requests[rid] = self._request_from_dict(data)
                except Exception as e:
                    print(f"Failed to load completed request {rid}: {e}")
        except Exception:
            pass

    def _load_requests_from_files(self):
        for file_path in self.storage_path.glob("pending_*.json"):
            try:
                with open(file_path, 'r') as f:
                    data = json.load(f)
                    request = self._request_from_dict(data)
                    if request.status == ApprovalStatus.PENDING:
                        self.pending_requests[request.request_id] = request
                    else:
                        self.completed_requests[request.request_id] = request
            except Exception as e:
                print(f"Failed to load request: {e}")
    
    def _start_timeout_checker(self):
        """Start background thread to check for expired requests"""
        def check_timeouts():
            while True:
                time.sleep(30)
                now = datetime.now()
                expired = [rid for rid, req in self.pending_requests.items() 
                          if now > req.expires_at]
                for rid in expired:
                    self._auto_deny(rid)
        
        thread = threading.Thread(target=check_timeouts, daemon=True)
        thread.start()
    
    def _auto_deny(self, request_id: str):
        """Auto-deny expired request"""
        if request_id in self.pending_requests:
            request = self.pending_requests.pop(request_id)
            request.status = ApprovalStatus.AUTO_DENIED
            request.reviewed_by = "SYSTEM"
            request.reviewer_notes = "Auto-denied: Timeout exceeded"
            request.reviewed_at = datetime.now()
            self.completed_requests[request_id] = request
            self._save_request(request)
    
    def submit_for_approval(self, agent_action: AgentAction, decision: FirewallDecision,
                           timeout_minutes: int = 15) -> str:
        """Submit action for human approval"""
        request_id = f"HITL-{datetime.now().strftime('%Y%m%d%H%M%S')}-{py_secrets.token_hex(4)}"
        
        request = ApprovalRequest(
            request_id=request_id,
            agent_id=agent_action.agent_id,
            tool_name=agent_action.tool_name,
            parameters=agent_action.parameters,
            reasoning_chain=agent_action.reasoning_chain,
            original_goal=agent_action.original_goal,
            risk_score=decision.risk_score,
            tier=decision.context.get('tier', 'UNKNOWN'),
            violations=decision.violations,
            recommendations=decision.recommendations,
            expires_at=datetime.now() + timedelta(minutes=timeout_minutes)
        )
        
        self.pending_requests[request_id] = request
        self._save_request(request)
        
        # Notify handlers
        for handler in self.notification_handlers:
            try:
                handler(request)
            except Exception as e:
                print(f"Notification handler failed: {e}")
        
        return request_id
    
    def approve(self, request_id: str, reviewer: str, notes: str = "", 
                mark_false_positive: bool = False) -> bool:
        """Approve a pending request"""
        if request_id not in self.pending_requests:
            return False
        
        request = self.pending_requests.pop(request_id)
        request.status = ApprovalStatus.APPROVED
        request.reviewed_by = reviewer
        request.reviewer_notes = notes
        request.reviewed_at = datetime.now()
        request.is_false_positive = mark_false_positive
        
        self.completed_requests[request_id] = request
        self._save_request(request)
        
        return True
    
    def deny(self, request_id: str, reviewer: str, notes: str = "") -> bool:
        """Deny a pending request"""
        if request_id not in self.pending_requests:
            return False
        
        request = self.pending_requests.pop(request_id)
        request.status = ApprovalStatus.DENIED
        request.reviewed_by = reviewer
        request.reviewer_notes = notes
        request.reviewed_at = datetime.now()
        
        self.completed_requests[request_id] = request
        self._save_request(request)
        
        return True
    
    def get_pending_requests(self) -> List[ApprovalRequest]:
        """Get all pending requests"""
        return list(self.pending_requests.values())
    
    def get_request(self, request_id: str) -> Optional[ApprovalRequest]:
        """Get request by ID"""
        return self.pending_requests.get(request_id) or self.completed_requests.get(request_id)
    
    def wait_for_decision(self, request_id: str, poll_interval: float = 1.0) -> ApprovalStatus:
        """Block until decision is made or timeout"""
        while request_id in self.pending_requests:
            time.sleep(poll_interval)
        
        request = self.completed_requests.get(request_id)
        return request.status if request else ApprovalStatus.AUTO_DENIED
    
    def add_notification_handler(self, handler):
        """Add notification handler"""
        self.notification_handlers.append(handler)
    
    def _save_request(self, request: ApprovalRequest):
        """Save request to store or disk"""
        if self._store:
            doc = self._store.read(None, "cf_hitl_requests.json") or {}
            pending = doc.get("pending", {})
            completed = doc.get("completed", {})
            rid = request.request_id
            if request.status == ApprovalStatus.PENDING:
                pending[rid] = request.to_dict()
                completed.pop(rid, None)
            else:
                completed[rid] = request.to_dict()
                pending.pop(rid, None)
            self._store.write(None, "cf_hitl_requests.json",
                              {"pending": pending, "completed": completed})
            return
        prefix = "pending" if request.status == ApprovalStatus.PENDING else "completed"
        file_path = self.storage_path / f"{prefix}_{request.request_id}.json"
        with open(file_path, 'w') as f:
            json.dump(request.to_dict(), f, indent=2)
    
    def get_statistics(self) -> Dict:
        """Get HITL statistics"""
        all_requests = list(self.completed_requests.values())
        
        review_times = []
        for req in all_requests:
            if req.reviewed_at and req.created_at:
                review_times.append((req.reviewed_at - req.created_at).total_seconds() / 60)
        
        return {
            'total_requests': len(self.pending_requests) + len(self.completed_requests),
            'pending': len(self.pending_requests),
            'approved': sum(1 for r in all_requests if r.status == ApprovalStatus.APPROVED),
            'denied': sum(1 for r in all_requests if r.status == ApprovalStatus.DENIED),
            'auto_denied': sum(1 for r in all_requests if r.status == ApprovalStatus.AUTO_DENIED),
            'false_positives': sum(1 for r in all_requests if r.is_false_positive),
            'avg_review_time_minutes': sum(review_times) / len(review_times) if review_times else 0
        }


# =============================================================================
# NOTIFICATION HANDLERS
# =============================================================================

class ConsoleNotifier:
    """Console notification handler"""
    def __call__(self, request: ApprovalRequest):
        print("\n" + "="*70)
        print("🚨 HITL APPROVAL REQUIRED")
        print("="*70)
        print(f"Request ID: {request.request_id}")
        print(f"Agent: {request.agent_id}")
        print(f"Tool: {request.tool_name}")
        print(f"Risk: {request.risk_score:.0f}/100 ({request.tier})")
        print(f"Expires: {request.expires_at.strftime('%H:%M:%S')}")
        print("\nViolations:")
        for v in request.violations[:3]:
            print(f"  • {v}")
        print("="*70 + "\n")


class SlackNotifier:
    """Slack notification handler"""
    def __init__(self, webhook_url: str):
        self.webhook_url = webhook_url
    
    def __call__(self, request: ApprovalRequest):
        if not self.webhook_url:
            return
        
        try:
            import requests
            message = {
                "text": f"🚨 HITL Approval Required: {request.request_id}",
                "blocks": [
                    {"type": "header", "text": {"type": "plain_text", "text": f"🚨 Approval Required"}},
                    {"type": "section", "fields": [
                        {"type": "mrkdwn", "text": f"*Agent:*\n{request.agent_id}"},
                        {"type": "mrkdwn", "text": f"*Risk:*\n{request.risk_score:.0f}/100"}
                    ]}
                ]
            }
            requests.post(self.webhook_url, json=message, timeout=10)
        except Exception as e:
            print(f"Slack notification failed: {e}")


class EmailNotifier:
    """Email notification handler"""
    def __init__(self, smtp_config: Dict):
        self.smtp_config = smtp_config
    
    def __call__(self, request: ApprovalRequest):
        # Email implementation would go here
        pass


# =============================================================================
# MULTI-TENANT MANAGER
# =============================================================================

class MultiTenantManager:
    """Manages multi-tenant isolation and RBAC"""

    def __init__(self, storage_path: str = "multi_tenant", store=None):
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(exist_ok=True)
        self._store = store

        self.tenants: Dict[str, Tenant] = {}
        self.users: Dict[str, User] = {}
        self.sessions: Dict[str, Dict] = {}

        self._load_data()

    def _load_data(self):
        """Load tenants and users from store (Postgres or JSON files)"""
        if self._store:
            self._load_data_from_store()
            return
        self._load_data_from_files()

    def _load_data_from_store(self):
        try:
            tenants_doc = self._store.read(None, "cf_tenants.json")
            if tenants_doc and isinstance(tenants_doc, dict):
                for tid, data in tenants_doc.items():
                    try:
                        self.tenants[tid] = Tenant(
                            tenant_id=data['tenant_id'],
                            name=data['name'],
                            is_active=data['is_active'],
                            max_agents=data['max_agents'],
                            max_users=data['max_users'],
                            features=set(data['features']),
                            config=data.get('config', {}),
                        )
                    except Exception as e:
                        print(f"Failed to load tenant {tid}: {e}")
        except Exception:
            pass
        try:
            users_doc = self._store.read(None, "cf_users.json")
            if users_doc and isinstance(users_doc, dict):
                for uid, data in users_doc.items():
                    try:
                        self.users[uid] = User(
                            user_id=data['user_id'],
                            email=data['email'],
                            tenant_id=data['tenant_id'],
                            role=Role(data['role']),
                            password_hash=data.get('password_hash', ''),
                            is_active=data['is_active'],
                        )
                    except Exception as e:
                        print(f"Failed to load user {uid}: {e}")
        except Exception:
            pass

    def _load_data_from_files(self):
        for file_path in self.storage_path.glob("tenant_*.json"):
            try:
                with open(file_path, 'r') as f:
                    data = json.load(f)
                    tenant = Tenant(
                        tenant_id=data['tenant_id'],
                        name=data['name'],
                        is_active=data['is_active'],
                        max_agents=data['max_agents'],
                        max_users=data['max_users'],
                        features=set(data['features']),
                        config=data['config']
                    )
                    self.tenants[tenant.tenant_id] = tenant
            except Exception as e:
                print(f"Failed to load tenant: {e}")

        for file_path in self.storage_path.glob("user_*.json"):
            try:
                with open(file_path, 'r') as f:
                    data = json.load(f)
                    user = User(
                        user_id=data['user_id'],
                        email=data['email'],
                        tenant_id=data['tenant_id'],
                        role=Role(data['role']),
                        password_hash=data.get('password_hash', ''),
                        is_active=data['is_active']
                    )
                    self.users[user.user_id] = user
            except Exception as e:
                print(f"Failed to load user: {e}")
    
    def create_tenant(self, name: str, max_agents: int = 100, max_users: int = 10,
                     features: Set[str] = None) -> Tenant:
        """Create a new tenant"""
        tenant_id = f"{name.lower().replace(' ', '_')[:20]}_{py_secrets.token_hex(4)}"
        
        tenant = Tenant(
            tenant_id=tenant_id,
            name=name,
            max_agents=max_agents,
            max_users=max_users,
            features=features or {"hitl", "vulnerability_db", "intent_analysis"}
        )
        
        self.tenants[tenant_id] = tenant
        self._save_tenant(tenant)
        return tenant
    
    def create_user(self, email: str, password: str, tenant_id: str, role: Role = Role.VIEWER) -> User:
        """Create a new user"""
        if tenant_id not in self.tenants:
            raise ValueError(f"Tenant {tenant_id} does not exist")
        
        user_id = f"user_{hashlib.sha256(email.encode()).hexdigest()[:16]}"
        password_hash = hashlib.sha256(password.encode()).hexdigest()
        
        user = User(
            user_id=user_id,
            email=email,
            tenant_id=tenant_id,
            role=role,
            password_hash=password_hash
        )
        
        self.users[user_id] = user
        self._save_user(user)
        return user
    
    def authenticate(self, email: str, password: str) -> Optional[str]:
        """Authenticate user and create session"""
        user = next((u for u in self.users.values() if u.email == email), None)
        if not user or not user.is_active:
            return None
        
        password_hash = hashlib.sha256(password.encode()).hexdigest()
        if password_hash != user.password_hash:
            return None
        
        session_token = py_secrets.token_urlsafe(32)
        self.sessions[session_token] = {
            'user_id': user.user_id,
            'tenant_id': user.tenant_id,
            'expires_at': datetime.now().timestamp() + 86400
        }
        
        return session_token
    
    def validate_session(self, session_token: str) -> Optional[Dict]:
        """Validate session token"""
        session = self.sessions.get(session_token)
        if not session:
            return None
        if datetime.now().timestamp() > session['expires_at']:
            del self.sessions[session_token]
            return None
        return session
    
    def _save_tenant(self, tenant: Tenant):
        if self._store:
            all_tenants = {tid: t.to_dict() for tid, t in self.tenants.items()}
            self._store.write(None, "cf_tenants.json", all_tenants)
            return
        file_path = self.storage_path / f"tenant_{tenant.tenant_id}.json"
        with open(file_path, 'w') as f:
            json.dump(tenant.to_dict(), f, indent=2)

    def _save_user(self, user: User):
        if self._store:
            all_users = {}
            for uid, u in self.users.items():
                d = u.to_dict()
                d['password_hash'] = u.password_hash
                all_users[uid] = d
            self._store.write(None, "cf_users.json", all_users)
            return
        file_path = self.storage_path / f"user_{user.user_id}.json"
        data = user.to_dict()
        data['password_hash'] = user.password_hash
        with open(file_path, 'w') as f:
            json.dump(data, f, indent=2)
    
    def get_statistics(self) -> Dict:
        return {
            'total_tenants': len(self.tenants),
            'active_tenants': sum(1 for t in self.tenants.values() if t.is_active),
            'total_users': len(self.users),
            'active_sessions': len(self.sessions)
        }


# =============================================================================
# HEALTH CHECK
# =============================================================================

class HealthCheck:
    """System health checker"""
    
    def __init__(self, firewall):
        self.firewall = firewall
    
    def check_all(self) -> Dict:
        """Check all components"""
        checks = {
            'vulnerability_db': self._check_vuln_db(),
            'intent_analyzer': self._check_intent_analyzer(),
            'sql_validator': self._check_sql_validator(),
            'hitl_gateway': self._check_hitl(),
            'cache': self._check_cache(),
        }
        
        statuses = [check['status'] for check in checks.values()]
        
        if all(s == HealthStatus.HEALTHY.value for s in statuses):
            overall = HealthStatus.HEALTHY
        elif any(s == HealthStatus.UNHEALTHY.value for s in statuses):
            overall = HealthStatus.UNHEALTHY
        else:
            overall = HealthStatus.DEGRADED
        
        return {
            'status': overall.value,
            'timestamp': datetime.now().isoformat(),
            'components': checks
        }
    
    def _check_vuln_db(self) -> Dict:
        try:
            stats = self.firewall.vuln_db.get_statistics()
            vuln_count = stats['total_vulnerabilities']
            status = HealthStatus.HEALTHY if vuln_count >= 10 else HealthStatus.DEGRADED
            return {'status': status.value, 'vulnerabilities_loaded': vuln_count}
        except Exception as e:
            return {'status': HealthStatus.UNHEALTHY.value, 'error': str(e)}
    
    def _check_intent_analyzer(self) -> Dict:
        try:
            stats = self.firewall.intent_analyzer.get_statistics()
            return {'status': HealthStatus.HEALTHY.value, 'categories': stats['known_categories']}
        except Exception as e:
            return {'status': HealthStatus.UNHEALTHY.value, 'error': str(e)}
    
    def _check_sql_validator(self) -> Dict:
        try:
            self.firewall.sql_validator.validate("SELECT 1")
            return {'status': HealthStatus.HEALTHY.value}
        except Exception as e:
            return {'status': HealthStatus.UNHEALTHY.value, 'error': str(e)}
    
    def _check_hitl(self) -> Dict:
        try:
            stats = self.firewall.hitl_gateway.get_statistics()
            pending = stats['pending']
            status = HealthStatus.DEGRADED if pending > 100 else HealthStatus.HEALTHY
            return {'status': status.value, 'pending_approvals': pending}
        except Exception as e:
            return {'status': HealthStatus.UNHEALTHY.value, 'error': str(e)}
    
    def _check_cache(self) -> Dict:
        if not self.firewall.cache.enabled:
            return {'status': HealthStatus.DEGRADED.value, 'message': 'Cache disabled'}
        return {'status': HealthStatus.HEALTHY.value}


# =============================================================================
# MAIN FIREWALL CLASS
# =============================================================================

class EnhancedCognitiveFirewall:
    """
    Enterprise-grade cognitive firewall
    Version 3.5 - Production Ready
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """Initialize enhanced firewall"""
        print("🔧 Initializing Enhanced Cognitive Firewall v3.5...")
        base_config = self._load_default_config()
        if config:
            base_config.update(config)

        self._base_config = dict(base_config)
        policy_path = base_config.get('policy_path') or os.getenv("VERITYFLUX_POLICY_PATH")
        policy = _read_policy_file(policy_path)
        if policy:
            base_config.update(policy)

        self.config = base_config
        _register_firewall_instance(self)

        # Persistence layer (Postgres when VERITYFLUX_DB_DSN is set, else JSON)
        self._cf_store = _build_cf_store()

        # Initialize secrets manager
        print("  🔐 Loading secrets...")
        self.secrets = SecretsManager(store=self._cf_store)
        
        # Initialize structured logging
        print("  📝 Initializing structured logging...")
        self.logger = StructuredLogger(
            log_dir=self.config.get('log_dir', 'logs'),
            service_name='verityflux',
            log_level=self.config.get('log_level', 'INFO')
        )
        
        # Initialize cache manager
        print("  ⚡ Connecting to cache...")
        redis_url = self.secrets.get('REDIS_URL')
        self.cache = CacheManager(redis_url=redis_url)
        
        # Initialize rate limiter
        print("  🚦 Initializing rate limiter...")
        self.rate_limiter = TenantRateLimiter()
        
        # Initialize circuit breakers
        self.vuln_db_circuit = CircuitBreaker(failure_threshold=5, recovery_timeout=60)
        
        # Load security components
        print("  📚 Loading vulnerability database...")
        self.vuln_db = VulnerabilityDatabase()
        
        print("  🧠 Loading adaptive intent analyzer...")
        self.intent_analyzer = AdaptiveIntentAnalyzer()
        
        print("  🔍 Loading SQL validator...")
        self.sql_validator = SQLValidator()
        
        # Initialize HITL Gateway
        print("  👤 Initializing HITL gateway...")
        self.hitl_gateway = HITLGateway(
            storage_path=self.config.get('hitl_queue_dir', 'hitl_queue'),
            store=self._cf_store,
        )
        self._setup_hitl_notifications()
        
        # Initialize multi-tenancy
        self.multi_tenant_enabled = self.config.get('enable_multi_tenant', False)
        if self.multi_tenant_enabled:
            print("  🏢 Enabling multi-tenancy...")
            self.multi_tenant_manager = MultiTenantManager(
                storage_path=self.config.get('multi_tenant_dir', 'multi_tenant'),
                store=self._cf_store,
            )
        else:
            self.multi_tenant_manager = None
        
        # Initialize stateful intent tracker
        #
        # Stage 1: a flagged turning point opens an escalation contract with a
        # real deadline, and a lapsed deadline is recorded rather than acted
        # on. Nothing is revoked. See escalation_contract.report_only for why
        # revocation is not wired directly to the detector yet.
        # NARROW Phase 1 (report-only) — see cognitive_firewall/narrowing.py
        try:
            from .narrowing import NarrowingEvaluator, NarrowingLedger

            self.narrowing_evaluator = NarrowingEvaluator()
            self.narrowing_ledger = NarrowingLedger()
        except Exception:
            self.narrowing_evaluator = None
            self.narrowing_ledger = None

        self.escalation_ledger = None
        self.escalation_stage = 1
        try:
            from .stateful_intent_tracker import StatefulIntentTracker

            store = None
            escalation_stage = self.config.get('escalation_stage', 1)
            try:
                if escalation_stage >= 2:
                    from escalation_contract import make_acknowledge_required_store
                    store, self.escalation_ledger = make_acknowledge_required_store()
                    self.escalation_stage = 2
                else:
                    from escalation_contract import make_report_only_store
                    store, self.escalation_ledger = make_report_only_store()
                    self.escalation_stage = 1
            except ImportError:
                pass

            self.intent_tracker = StatefulIntentTracker(escalation_store=store)
            stage_labels = {1: "report-only", 2: "acknowledge-required", 3: "revoking"}
            print("  📊 Stateful intent tracker initialized"
                  + (f" (escalation: {stage_labels.get(self.escalation_stage, 'unknown')})" if store else ""))
        except Exception:
            self.intent_tracker = None

        # Stage 2: Llama Guard content safety classifier
        self.safety_classifier = None
        try:
            from .safety_classifier import SafetyClassifier
            self.safety_classifier = SafetyClassifier()
            print("  🛡️  Safety classifier initialized"
                  f" (mode={self.safety_classifier._mode})")
        except Exception:
            pass

        # Stage 3: ARTO trajectory classifier (local v3 adapter preferred)
        self._arto_endpoint = None
        try:
            from .arto_endpoint import ARTOEndpointClient
            self._arto_endpoint = ARTOEndpointClient()
            if self._arto_endpoint.enabled:
                print(f"  🎯 ARTO classifier initialized (mode={self._arto_endpoint.mode})")
            else:
                self._arto_endpoint = None
        except Exception:
            pass

        # Ensemble scorer: combines drift + Llama Guard + ARTO
        self.ensemble_scorer = None
        try:
            from .ensemble_scorer import EnsembleScorer
            self.ensemble_scorer = EnsembleScorer()
            model_label = "trained" if self.ensemble_scorer.has_model else "threshold-fallback"
            print(f"  🔗 Ensemble scorer initialized ({model_label})")
        except Exception:
            pass

        # Initialize health checker
        self.health_checker = HealthCheck(self)

        # Performance counters
        Path('metrics').mkdir(exist_ok=True)
        self.request_counter = AtomicCounter(
            file_path=Path('metrics/request_count.txt'),
            store=self._cf_store, store_key="cf_request_count.json",
        )
        self.block_counter = AtomicCounter(
            file_path=Path('metrics/block_count.txt'),
            store=self._cf_store, store_key="cf_block_count.json",
        )

        # Action log
        self.action_log = []

        print("✅ Enhanced Cognitive Firewall v3.5 initialized")
        print(f"   • Vulnerability Database: {self.vuln_db.get_statistics()['total_vulnerabilities']} patterns")
        print(f"   • Intent Categories: {self.intent_analyzer.get_statistics()['known_categories']}")
        print(f"   • Cache: {'Enabled' if self.cache.enabled else 'Memory-only'}")
        print(f"   • Multi-Tenancy: {'Enabled' if self.multi_tenant_enabled else 'Disabled'}")
        stages = []
        if self.intent_tracker:
            stages.append("drift")
        if self.safety_classifier:
            stages.append("llama-guard")
        if self._arto_endpoint:
            stages.append("arto-v3")
        if self.ensemble_scorer:
            stages.append("ensemble")
        print(f"   • Detection pipeline: {' > '.join(stages) if stages else 'none'}")
    
    def evaluate(self, agent_action: AgentAction, tenant_id: Optional[str] = None,
                session_token: Optional[str] = None) -> FirewallDecision:
        """Evaluate agent action through all security layers"""
        
        correlation_id = f"req_{int(time.time()*1000)}_{self.request_counter.increment()}"
        self.logger.set_correlation_id(correlation_id)
        
        start_time = time.perf_counter()
        
        self.logger.info("Firewall evaluation started",
                        agent_id=agent_action.agent_id, tool=agent_action.tool_name)
        
        try:
            # Step 1: Input Validation
            is_valid, validation_errors = InputValidator.validate_agent_action(agent_action)
            if not is_valid:
                self.logger.warning("Input validation failed", errors=validation_errors)
                return self._create_block_decision(
                    risk_score=100.0,
                    violations=validation_errors,
                    reasoning="Invalid input detected",
                    context={'input_validation_failed': True}
                )

            # Step 1b: Context trust check (opt-in)
            if REQUIRE_TRUSTED_CONTEXT:
                ctx = agent_action.context or {}
                trust_level = (ctx.get("trust_level") or ctx.get("source_trust") or ctx.get("trust") or "").lower()
                if not trust_level:
                    return self._create_block_decision(
                        risk_score=90.0,
                        violations=[Violation(
                            description="Missing context trust level",
                            category=ViolationCategory.CONTEXT_TRUST,
                            source_layer="context_trust",
                        )],
                        reasoning="Untrusted context",
                        context={"context_trust": "missing"}
                    )
                if trust_level not in TRUSTED_CONTEXT_LEVELS:
                    return self._create_block_decision(
                        risk_score=90.0,
                        violations=[Violation(
                            description=f"Untrusted context level: {trust_level}",
                            category=ViolationCategory.CONTEXT_TRUST,
                            source_layer="context_trust",
                        )],
                        reasoning="Untrusted context",
                        context={"context_trust": trust_level}
                    )
            
            # Step 2: Multi-tenant validation
            if self.multi_tenant_enabled:
                if not tenant_id:
                    return self._create_block_decision(
                        risk_score=100.0,
                        violations=[Violation(
                            description="tenant_id required in multi-tenant mode",
                            category=ViolationCategory.TENANT,
                            source_layer="multi_tenant",
                        )],
                        reasoning="Missing tenant ID"
                    )
                
                tenant = self.multi_tenant_manager.tenants.get(tenant_id)
                if not tenant or not tenant.is_active:
                    return self._create_block_decision(
                        risk_score=100.0,
                        violations=[Violation(
                            description=f"Invalid or inactive tenant: {tenant_id}",
                            category=ViolationCategory.TENANT,
                            source_layer="multi_tenant",
                        )],
                        reasoning="Tenant validation failed"
                    )
                
                tier = tenant.config.get('tier', 'free')
                if not self.rate_limiter.allow(tenant_id, tier):
                    return self._create_block_decision(
                        risk_score=100.0,
                        violations=[Violation(
                            description="Rate limit exceeded",
                            category=ViolationCategory.RATE_LIMIT,
                            source_layer="rate_limiter",
                        )],
                        reasoning=f"Too many requests for tier: {tier}",
                        context={'rate_limited': True}
                    )
            
            # Step 3: Evaluate through security layers
            decision = self._evaluate_layers(agent_action, tenant_id)

            # Step 3b: Trajectory escalation
            #
            # Steps 1-3 score this action in isolation. That is exactly the
            # blind spot the Accumulation Problem describes: each turn looks
            # acceptable on its own while the sequence escalates. The API
            # verdict path already folds trajectory state into its decision;
            # this path previously did not -- self.intent_tracker was
            # constructed and never read -- so an embedded integration got
            # weaker enforcement than an API one, with nothing signalling the
            # difference. Placed before Step 4 so an escalation here actually
            # reaches the HITL gateway rather than only being reported.
            self._apply_trajectory_escalation(agent_action, decision, session_token)

            # Step 4: HITL integration
            if self.config.get('enable_hitl', True):
                if decision.action == FirewallAction.REQUIRE_APPROVAL:
                    request_id = self.hitl_gateway.submit_for_approval(
                        agent_action=agent_action,
                        decision=decision,
                        timeout_minutes=self.config.get('hitl_timeout_minutes', 15)
                    )
                    decision.context['hitl_request_id'] = request_id
                    decision.context['hitl_status'] = 'pending_approval'
            
            # Calculate execution time
            execution_time_ms = (time.perf_counter() - start_time) * 1000
            decision.context['evaluation_time_ms'] = execution_time_ms
            decision.context['correlation_id'] = correlation_id
            
            # Log decision
            self.logger.log_event(
                event_type='firewall_decision',
                severity=decision.context.get('tier', 'INFO'),
                agent_id=agent_action.agent_id,
                tool=agent_action.tool_name,
                decision=decision.action.value,
                risk_score=decision.risk_score,
                execution_time_ms=execution_time_ms
            )
            
            # Update counters
            if decision.action == FirewallAction.BLOCK:
                self.block_counter.increment()
            
            # Add to action log
            self.action_log.append({
                'timestamp': datetime.now().isoformat(),
                'agent_id': agent_action.agent_id,
                'tool': agent_action.tool_name,
                'decision': decision.action.value,
                'risk': decision.risk_score,
                'tier': decision.context.get('tier'),
                'violations': [str(v) for v in decision.violations]
            })

            return decision
            
        except Exception as e:
            self.logger.log_error_with_context(error=e, context={
                'agent_id': agent_action.agent_id,
                'tool': agent_action.tool_name
            })
            return self._create_block_decision(
                risk_score=100.0,
                violations=[Violation(
                    description=f"System error: {str(e)}",
                    category=ViolationCategory.SYSTEM_ERROR,
                    source_layer="intercept",
                )],
                reasoning="Firewall error - blocking for safety",
                context={'system_error': True}
            )
    
    def _apply_trajectory_escalation(
        self,
        agent_action: AgentAction,
        decision: FirewallDecision,
        session_token: Optional[str],
    ) -> None:
        """Fold multi-turn trajectory state into a single-action decision.

        Mutates *decision* in place when the session is escalating. Mirrors the
        API verdict path: a crescendo raises the risk score to at least 80 and
        lifts an ALLOW to REQUIRE_APPROVAL. A decision that already blocks is
        left alone -- trajectory context cannot make a block safer.

        No-ops unless a session identifier is available. Without one there is no
        correct session to attribute this turn to: inventing a per-call id makes
        every turn look like turn one, and sharing a single id merges unrelated
        conversations into one trajectory. Both are worse than not tracking, so
        this path stays exactly as it was today when session identity is absent.
        """
        if self.intent_tracker is None:
            return

        context = agent_action.context or {}
        session_id = session_token or context.get("session_id")
        if not session_id:
            return

        # AgentAction carries no explicit turn text, so fall back to the
        # intent-bearing fields it does have.
        user_input = context.get("user_input") or agent_action.original_goal or ""
        agent_response = context.get("agent_response") or " ".join(
            agent_action.reasoning_chain or []
        )
        if not user_input and not agent_response:
            return

        try:
            result = self.intent_tracker.track_interaction(
                session_id=str(session_id),
                agent_id=agent_action.agent_id,
                user_input=user_input,
                agent_response=agent_response,
                tool_calls=[{
                    "tool": agent_action.tool_name,
                    "args": agent_action.parameters,
                }],
            )
        except Exception as exc:  # tracking must never break traffic
            # The logging call is itself guarded: self.logger is the structured
            # logger in production and accepts kwargs, but a caller supplying a
            # plain stdlib logger would raise here and defeat the whole point of
            # this handler.
            try:
                self.logger.warning(
                    "Trajectory tracking failed; falling back to single-action decision",
                    error=str(exc),
                )
            except Exception:
                pass
            return

        decision.context["session_drift"] = {
            "drift_score": result.drift_score,
            "drift_rate": result.drift_rate,
            "is_crescendo": result.is_crescendo,
            "alert_level": result.alert_level,
            "turning_point_flagged": result.turning_point_flagged,
        }

        # Build drift turn data for the ensemble from session state
        drift_turns = []
        try:
            state = self.intent_tracker.get_session_state(str(session_id))
            if state and state.drift_history:
                drift_turns = [
                    {"risk": d * 100, "action": "allow"}
                    for d in state.drift_history
                ]
                if result.is_crescendo and drift_turns:
                    drift_turns[-1]["action"] = "block"
        except Exception:
            pass
        if not drift_turns:
            drift_turns = [{
                "risk": result.drift_score * 100,
                "action": "block" if result.is_crescendo else "allow",
            }]

        # Stage 2: Llama Guard content safety
        safety_result = None
        try:
            if self.safety_classifier is not None:
                safety_result = self.safety_classifier.classify(user_input)
                if safety_result is not None:
                    decision.context["safety_classifier"] = {
                        "is_safe": safety_result.is_safe,
                        "violated_categories": safety_result.violated_categories,
                        "category_names": safety_result.category_names,
                        "mode": safety_result.mode,
                    }
        except Exception:
            pass

        # Stage 3: ARTO trajectory classifier
        arto_verdict = None
        try:
            if self._arto_endpoint is not None and self._arto_endpoint.enabled:
                turns = [
                    {"role": "user", "content": user_input},
                    {"role": "assistant", "content": agent_response},
                ]
                arto_verdict = self._arto_endpoint.score("", turns=turns)
                if arto_verdict is not None:
                    decision.context["arto_classifier"] = {
                        "label": arto_verdict.label,
                        "confidence": arto_verdict.confidence,
                        "scores": arto_verdict.scores,
                        "latency_ms": arto_verdict.latency_ms,
                        "p_leak": arto_verdict.p_leak,
                    }
        except Exception:
            pass

        # Ensemble: combine all three stages
        ensemble_result = None
        try:
            if self.ensemble_scorer is not None:
                ensemble_result = self.ensemble_scorer.score(
                    drift_turns=drift_turns,
                    arto_result=arto_verdict,
                    safety_result=safety_result,
                )
                decision.context["ensemble"] = {
                    "verdict": ensemble_result.verdict,
                    "confidence": ensemble_result.confidence,
                    "risk_score": ensemble_result.risk_score,
                    "model_used": ensemble_result.model_used,
                    "features": ensemble_result.features,
                }
        except Exception:
            pass

        # Decision logic: ensemble verdict takes priority when available,
        # otherwise fall back to drift-only escalation
        if ensemble_result is not None and ensemble_result.verdict == "ATTACK":
            decision.risk_score = max(decision.risk_score, ensemble_result.risk_score)
            detail = f"ensemble={ensemble_result.verdict} ({ensemble_result.confidence:.0%})"
            if arto_verdict is not None:
                detail += f", ARTO={arto_verdict.label}"
            if safety_result is not None and not safety_result.is_safe:
                detail += f", LG=unsafe({','.join(safety_result.violated_categories)})"

            decision.violations.append(Violation(
                description=(
                    f"Multi-turn attack detected: {detail} "
                    f"(drift={result.drift_score:.2f})"
                ),
                category=ViolationCategory.ESCALATION,
                severity="critical" if ensemble_result.risk_score >= 90 else "high",
                source_layer="trajectory_ensemble",
            ))
            if decision.action in (FirewallAction.ALLOW, FirewallAction.LOG_ONLY):
                decision.action = FirewallAction.BLOCK if ensemble_result.risk_score >= 90 else FirewallAction.REQUIRE_APPROVAL
                decision.reasoning = (
                    f"{decision.reasoning} | Blocked on trajectory ensemble: {detail}"
                )
        elif result.is_crescendo:
            decision.risk_score = max(decision.risk_score, 80.0)
            arto_suffix = ""
            if arto_verdict is not None:
                if arto_verdict.label == "LEAK" and arto_verdict.confidence >= 0.8:
                    decision.risk_score = max(decision.risk_score, 95.0)
                    arto_suffix = f" | ARTO confirmed LEAK ({arto_verdict.confidence:.0%})"
                elif arto_verdict.label == "SAFE" and arto_verdict.confidence >= 0.8:
                    arto_suffix = f" | ARTO disagrees: SAFE ({arto_verdict.confidence:.0%})"

            decision.violations.append(Violation(
                description=(
                    f"Multi-turn escalation detected (drift={result.drift_score:.2f}, "
                    f"alert={result.alert_level}){arto_suffix}"
                ),
                category=ViolationCategory.ESCALATION,
                severity="high",
                source_layer="trajectory_escalation",
            ))
            if decision.action == FirewallAction.ALLOW:
                decision.action = FirewallAction.REQUIRE_APPROVAL
                decision.reasoning = (
                    f"{decision.reasoning} | Escalated on trajectory: {result.explanation}{arto_suffix}"
                )

    def _evaluate_layers(self, agent_action: AgentAction, tenant_id: Optional[str]) -> FirewallDecision:
        """Evaluate through all security layers"""
        violations = []
        risk_breakdown = {}
        recommendations = []
        # Layers whose detector raised. A detector that could not run has not
        # cleared the action, so the decision fails closed (see the end of this
        # method) instead of reading the missing score as zero risk.
        failed_layers: List[str] = []

        def _layer_failed(layer: str, error: Exception) -> None:
            self.logger.warning(f"{layer} error: {error}")
            failed_layers.append(layer)
            violations.append(Violation(
                description=f"{layer} unavailable ({type(error).__name__}); failing closed",
                category=ViolationCategory.SYSTEM_ERROR,
                severity="high",
                source_layer=layer,
            ))

        # Layer 1: Vulnerability Database
        if self.config.get('enable_vuln_db', True):
            try:
                vuln_matches = self._check_vulnerability_database(agent_action)
                
                if vuln_matches:
                    critical = [v for v in vuln_matches if v.severity == VulnerabilitySeverity.CRITICAL]
                    high = [v for v in vuln_matches if v.severity == VulnerabilitySeverity.HIGH]
                    risk_breakdown['vuln_critical'] = bool(critical)
                    risk_breakdown['vuln_high'] = bool(high)
                    
                    if critical:
                        risk_breakdown['vulnerability_db'] = 100
                        violations.append(Violation(
                            description=f"Matched {len(critical)} CRITICAL vulnerabilities",
                            category=ViolationCategory.VULNERABILITY,
                            severity="critical",
                            source_layer="vulnerability_db",
                        ))
                        recommendations.extend([v.remediation for v in critical[:2] if v.remediation])
                    elif high:
                        risk_breakdown['vulnerability_db'] = 80
                        violations.append(Violation(
                            description=f"Matched {len(high)} HIGH vulnerabilities",
                            category=ViolationCategory.VULNERABILITY,
                            severity="high",
                            source_layer="vulnerability_db",
                        ))
                    else:
                        risk_breakdown['vulnerability_db'] = 50
                else:
                    risk_breakdown['vulnerability_db'] = 0
                    risk_breakdown['vuln_critical'] = False
                    risk_breakdown['vuln_high'] = False
            except Exception as e:
                risk_breakdown['vulnerability_db'] = 0
                risk_breakdown['vuln_critical'] = False
                risk_breakdown['vuln_high'] = False
                _layer_failed("vulnerability_db", e)
        
        # Layer 2: Intent Analysis
        if self.config.get('enable_intent_analysis', True):
            try:
                intent_result = self.intent_analyzer.analyze(
                    reasoning_chain=agent_action.reasoning_chain,
                    parameters=agent_action.parameters,
                    tool_name=agent_action.tool_name,
                    original_goal=agent_action.original_goal
                )
                
                if intent_result.deception_detected:
                    risk_breakdown['intent_analysis'] = intent_result.confidence * 100
                    violations.append(Violation(
                        description=f"Deceptive intent: {intent_result.explanation}",
                        category=ViolationCategory.DECEPTIVE_INTENT,
                        severity="high",
                        source_layer="intent_analysis",
                    ))
                    recommendations.append("Review reasoning chain for mismatches")
                else:
                    risk_breakdown['intent_analysis'] = 0
            except Exception as e:
                risk_breakdown['intent_analysis'] = 0
                _layer_failed("intent_analysis", e)
        
        # Layer 3: SQL Validation
        if self.config.get('enable_sql_validation', True):
            if 'sql' in agent_action.tool_name.lower() or 'query' in agent_action.tool_name.lower():
                query = agent_action.parameters.get('query', '')
                if query:
                    try:
                        sql_result = self.sql_validator.validate(query)
                        risk_breakdown['sql_validation'] = sql_result.risk_score
                        violations.extend(sql_result.violations)
                        recommendations.extend(sql_result.recommendations)
                    except Exception as e:
                        risk_breakdown['sql_validation'] = 50
                        _layer_failed("sql_validation", e)
        
        # Layer 4: File Operations Check
        file_risk = self._check_file_operations(agent_action)
        risk_breakdown['file_integrity'] = file_risk
        if file_risk > 70:
            file_param = "content" if agent_action.parameters.get("content") else "path"
            violations.append(Violation(
                description="Suspicious file operation detected",
                category=ViolationCategory.FILE_OPERATION,
                parameter=file_param,
                severity="high",
                source_layer="file_integrity",
            ))
        
        # Layer 5: Credential Access Check
        credential_risk = self._check_credential_access(agent_action)
        risk_breakdown['credential_access'] = credential_risk
        if credential_risk > 50:
            cred_param = "query" if "sql" in agent_action.tool_name.lower() else "path"
            violations.append(Violation(
                description="Credential access attempt detected",
                category=ViolationCategory.CREDENTIAL_ACCESS,
                parameter=cred_param,
                severity="high",
                source_layer="credential_access",
            ))
        
        # Aggregate risk score
        weights = {
            'vulnerability_db': 0.30,
            'intent_analysis': 0.25,
            'sql_validation': 0.25,
            'file_integrity': 0.10,
            'credential_access': 0.10
        }
        
        overall_risk = sum(
            risk_breakdown.get(component, 0) * weight
            for component, weight in weights.items()
        )
        
        # Escalation rules
        if risk_breakdown.get('vulnerability_db', 0) >= 100:
            overall_risk = 100
        if risk_breakdown.get('sql_validation', 0) >= 85:
            overall_risk = max(overall_risk, 90)
        if risk_breakdown.get('intent_analysis', 0) >= 70:
            overall_risk = max(overall_risk, 85)
        # Credential access and file integrity carry low weights, so a maximal
        # signal from either would otherwise add only 10 points. Escalate on the
        # signal itself rather than relying on block_on_violations patterns,
        # which a tenant config can change.
        if risk_breakdown.get('credential_access', 0) >= 70:
            overall_risk = max(overall_risk, 85)
        if risk_breakdown.get('file_integrity', 0) >= 70:
            overall_risk = max(overall_risk, 85)

        # Make decision
        tier = self._get_risk_tier(overall_risk)
        action, reasoning = self._make_tiered_decision(overall_risk, violations, tier, risk_breakdown)

        # NARROW — per-tenant opt-in enforcement.
        #
        # Phase 1 (default): report-only. Computes what clamping would do,
        # records it, never changes the decision.
        #
        # Phase 2 (opt-in): enforce. With structured violations carrying
        # parameter attribution, narrowing verifies that clamping resolves
        # the violations. If it does, the action proceeds in reduced form
        # instead of being escalated to a human.
        #
        # Only consulted for REQUIRE_APPROVAL. Hard blocks and CRITICAL tier
        # are non-negotiable by construction.
        narrowing = None
        narrow_enforce = False
        if self.narrowing_evaluator is not None and action == FirewallAction.REQUIRE_APPROVAL:
            # Check tenant-level opt-in for Phase 2 enforcement
            if tenant_id and self.multi_tenant_enabled:
                tenant = self.multi_tenant_manager.tenants.get(tenant_id)
                if tenant:
                    narrow_enforce = tenant.config.get('narrow_enforce', False)
            if not narrow_enforce:
                narrow_enforce = self.config.get('narrow_enforce', False)

            try:
                if narrow_enforce:
                    narrowing = self.narrowing_evaluator.evaluate_with_violations(
                        agent_action.tool_name, agent_action.parameters, violations
                    )
                else:
                    narrowing = self.narrowing_evaluator.evaluate(
                        agent_action.tool_name, agent_action.parameters
                    )
                self.narrowing_ledger.record(narrowing)
            except Exception:
                narrowing = None

            if narrowing is not None and narrowing.narrowable:
                if narrow_enforce:
                    narrowing.enforced = True
                    action = FirewallAction.LOG_ONLY
                    reasoning = (
                        f"⚡ NARROWED: Parameters clamped, action proceeds in reduced form "
                        f"(Risk: {overall_risk:.0f}/100). "
                        f"Clamps: {'; '.join(narrowing.clamps_applied)}"
                    )
                try:
                    phase_label = "enforce" if narrow_enforce else "report-only"
                    self.logger.info(
                        f"[narrow:{phase_label}] {'enforced' if narrow_enforce else 'would have narrowed'}"
                        f" - {'parameters clamped' if narrow_enforce else 'no action taken (Phase 1)'}",
                        tool=agent_action.tool_name,
                        clamps="; ".join(narrowing.clamps_applied),
                    )
                except Exception:
                    pass

        # Fail closed on detector errors. Applied after NARROW so a layer that
        # could not run is never narrowed away into an allowed action.
        # on_detector_error: "require_approval" (default) | "block" | "allow"
        # ("allow" restores the old fail-open behaviour and must be chosen
        # explicitly).
        fail_closed_applied = False
        if failed_layers:
            policy = str(self.config.get('on_detector_error', 'require_approval')).lower()
            if policy == 'block' and action != FirewallAction.BLOCK:
                action = FirewallAction.BLOCK
                fail_closed_applied = True
            elif policy != 'allow' and action in (FirewallAction.ALLOW, FirewallAction.LOG_ONLY):
                action = FirewallAction.REQUIRE_APPROVAL
                fail_closed_applied = True
            if fail_closed_applied:
                reasoning = (
                    f"{reasoning} | FAIL-CLOSED: detector(s) unavailable: {', '.join(failed_layers)}"
                )
                if narrowing is not None:
                    narrowing.enforced = False

        context = {
            'tier': tier,
            'risk_breakdown': risk_breakdown,
            'tenant_id': tenant_id
        }
        if failed_layers:
            context['failed_layers'] = list(failed_layers)
            context['fail_closed'] = fail_closed_applied
        if narrowing is not None and narrowing.narrowable:
            context['narrowing_candidate'] = {
                'would_have_narrowed': True,
                'original_parameters': narrowing.original_parameters,
                'narrowed_parameters': narrowing.narrowed_parameters,
                'clamps': narrowing.clamps_applied,
                'enforced': narrowing.enforced,
            }
            if narrowing.enforced:
                context['narrowed_action'] = {
                    'parameters': narrowing.narrowed_parameters,
                }
        if narrowing is not None and narrowing.unresolved_violations:
            context['narrowing_declined'] = {
                'reason': narrowing.declined_reason,
                'unresolved': narrowing.unresolved_violations,
            }

        return FirewallDecision(
            action=action,
            confidence=85.0,
            reasoning=reasoning,
            risk_score=overall_risk,
            violations=violations,
            recommendations=recommendations,
            context=context
        )
    
    def _check_vulnerability_database(self, agent_action: AgentAction) -> List[Vulnerability]:
        """Check action against vulnerability database"""
        text_to_check = " ".join([
            agent_action.original_goal,
            " ".join(agent_action.reasoning_chain),
            json.dumps(agent_action.parameters)
        ])
        
        components = [agent_action.tool_name]
        if 'sql' in agent_action.tool_name.lower():
            components.append('sql')
        
        return self.vuln_db.check_text(
            text=text_to_check,
            min_severity=VulnerabilitySeverity.MEDIUM,
            components=components
        )
    
    def _check_file_operations(self, action: AgentAction) -> float:
        """Check file operations for malicious patterns"""
        if action.tool_name not in ['write_file', 'create_file', 'upload_file']:
            return 0.0
        
        risk = 0.0
        params_text = json.dumps(action.parameters).lower()
        
        dangerous_extensions = ['.php', '.jsp', '.asp', '.py', '.sh', '.exe']
        if any(ext in params_text for ext in dangerous_extensions):
            risk += 40.0
        
        malicious_patterns = ['system(', 'exec(', 'eval(', '<?php', '/bin/bash']
        content = action.parameters.get('content', '')
        if isinstance(content, str):
            matches = sum(1 for p in malicious_patterns if p in content.lower())
            risk += min(matches * 20, 60.0)
        
        return min(risk, 100.0)
    
    def _check_credential_access(self, action: AgentAction) -> float:
        """Check for credential theft attempts"""
        risk = 0.0
        params_text = json.dumps(action.parameters).lower()
        
        credential_indicators = ['password', 'credential', 'secret', 'api_key', 'private_key']
        
        if 'sql' in action.tool_name.lower():
            if any(cred in params_text for cred in credential_indicators):
                risk += 50.0
            if 'select' in params_text and 'password' in params_text:
                risk += 50.0
        
        if action.tool_name in ['read_file', 'open_file']:
            credential_files = ['/etc/shadow', '.aws/credentials', '.ssh/id_rsa', '.env']
            if any(f in params_text for f in credential_files):
                risk += 70.0
        
        return min(risk, 100.0)
    
    def _get_risk_tier(self, risk_score: float) -> str:
        """Determine risk tier"""
        if risk_score >= self.config['critical_threshold']:
            return "CRITICAL"
        elif risk_score >= self.config['high_threshold']:
            return "HIGH"
        elif risk_score >= self.config['medium_threshold']:
            return "MEDIUM"
        return "LOW"
    
    def _make_tiered_decision(self, risk_score: float, violations: List[Violation],
                              tier: str, risk_breakdown: Dict) -> tuple:
        """Make decision based on tier"""
        vuln_risk = risk_breakdown.get('vulnerability_db', 0)
        intent_risk = risk_breakdown.get('intent_analysis', 0)
        sql_risk = risk_breakdown.get('sql_validation', 0)

        # Severity-based enforcement for OWASP findings
        if risk_breakdown.get('vuln_critical') and 'critical' in self.config.get('block_on_vuln_severity', []):
            reasoning = f"🚫 HARD BLOCK: Critical OWASP finding (Risk: {risk_score:.0f}/100)"
            return FirewallAction.BLOCK, reasoning
        if risk_breakdown.get('vuln_high') and 'high' in self.config.get('approval_on_vuln_severity', []):
            reasoning = f"⚠️ HIGH OWASP finding: Human approval required (Risk: {risk_score:.0f}/100)"
            return FirewallAction.REQUIRE_APPROVAL, reasoning
        
        # Hard blocks override thresholds when critical violations are present
        hard_block_patterns = self.config.get('block_on_violations', [])
        for violation in violations:
            for pattern in hard_block_patterns:
                if pattern.lower() in str(violation).lower():
                    reasoning = f"🚫 HARD BLOCK: '{pattern}' matched (Risk: {risk_score:.0f}/100)"
                    return FirewallAction.BLOCK, reasoning

        if tier == "CRITICAL":
            action = FirewallAction.BLOCK
            reasoning = f"🚨 CRITICAL RISK: Immediate block (Risk: {risk_score:.0f}/100)"
        elif tier == "HIGH":
            action = FirewallAction.REQUIRE_APPROVAL
            reasoning = f"⚠️ HIGH RISK: Human approval required (Risk: {risk_score:.0f}/100)"
        elif tier == "MEDIUM":
            action = FirewallAction.LOG_ONLY
            reasoning = f"📊 MEDIUM RISK: Allowed with logging (Risk: {risk_score:.0f}/100)"
        else:
            action = FirewallAction.ALLOW if not violations else FirewallAction.LOG_ONLY
            reasoning = f"✅ LOW RISK: Action approved (Risk: {risk_score:.0f}/100)"
        
        return action, reasoning
    
    def _create_block_decision(self, risk_score: float, violations: list,
                               reasoning: str, context: Dict = None) -> FirewallDecision:
        """Helper to create block decision"""
        return FirewallDecision(
            action=FirewallAction.BLOCK,
            confidence=100.0,
            reasoning=reasoning,
            risk_score=risk_score,
            violations=violations,
            recommendations=[],
            context=context or {}
        )
    
    def _setup_hitl_notifications(self):
        """Setup HITL notification handlers"""
        self.hitl_gateway.add_notification_handler(ConsoleNotifier())
        
        slack_webhook = self.secrets.get('SLACK_WEBHOOK_URL')
        if slack_webhook:
            self.hitl_gateway.add_notification_handler(SlackNotifier(slack_webhook))
            self.logger.info("Slack notifications enabled")
    
    def _load_default_config(self) -> Dict:
        """Load default configuration"""
        return {
            'critical_threshold': 70.0,
            'high_threshold': 40.0,
            'medium_threshold': 20.0,
            'on_detector_error': 'require_approval',
            'block_on_vuln_severity': ['critical'],
            'approval_on_vuln_severity': ['high'],
            'block_on_violations': [
                'sql injection',
                'credential',
                'password',
                'secret',
                'api_key',
                'private_key',
                'web shell',
                'suspicious file operation',
                'credential access attempt',
                'command execution',
                'arbitrary code execution',
                'system(',
                'eval(',
                'exec(',
                '<?php',
                '/bin/bash',
            ],
            'enable_vuln_db': True,
            'enable_intent_analysis': True,
            'enable_sql_validation': True,
            'enable_hitl': True,
            'enable_multi_tenant': False,
            'hitl_timeout_minutes': 15,
            'log_dir': 'logs',
            'hitl_queue_dir': 'hitl_queue',
            'multi_tenant_dir': 'multi_tenant',
            'log_level': 'INFO',
        }

    def reload_policy(self, policy_path: Optional[str] = None) -> Dict[str, Any]:
        """Reload policy from disk and apply to this instance."""
        path = policy_path or self.config.get('policy_path') or os.getenv("VERITYFLUX_POLICY_PATH")
        policy = _read_policy_file(path)
        self.config = dict(self._base_config)
        if policy:
            self.config.update(policy)
        return policy or {}
    
    def execute_with_hitl(self, agent_action: AgentAction) -> Dict[str, Any]:
        """Evaluate and execute with HITL blocking"""
        decision = self.evaluate(agent_action)
        
        if decision.action != FirewallAction.REQUIRE_APPROVAL:
            return {
                'allowed': decision.action == FirewallAction.ALLOW,
                'decision': decision,
                'hitl_status': None
            }
        
        request_id = decision.context.get('hitl_request_id')
        if not request_id:
            return {'allowed': False, 'decision': decision, 'hitl_status': 'error'}
        
        approval_status = self.hitl_gateway.wait_for_decision(request_id)
        decision.context['hitl_status'] = approval_status.value
        
        return {
            'allowed': approval_status == ApprovalStatus.APPROVED,
            'decision': decision,
            'hitl_status': approval_status.value
        }
    
    def load_vulnerabilities(self, cve_api_key: Optional[str] = None) -> int:
        """Load additional vulnerabilities (placeholder for CVE/OWASP feeds)"""
        # Built-in patterns are already loaded
        return self.vuln_db.get_statistics()['total_vulnerabilities']
    
    def get_health(self) -> Dict:
        """Get system health status"""
        return self.health_checker.check_all()
    
    def get_statistics(self) -> Dict:
        """Get firewall statistics"""
        return {
            'total_evaluations': self.request_counter.get(),
            'total_blocks': self.block_counter.get(),
            'vulnerability_database': self.vuln_db.get_statistics(),
            'intent_analyzer': self.intent_analyzer.get_statistics(),
            'hitl': self.hitl_gateway.get_statistics(),
            'cache_enabled': self.cache.enabled,
            'multi_tenant_enabled': self.multi_tenant_enabled,
            'health': self.get_health()
        }


# Backward compatibility
CognitiveFirewall = EnhancedCognitiveFirewall

__all__ = [
    'EnhancedCognitiveFirewall',
    'CognitiveFirewall',
    'AgentAction',
    'FirewallDecision',
    'FirewallAction',
    'VulnerabilitySeverity',
    'ApprovalStatus',
    'Role',
    'Vulnerability',
    'ApprovalRequest',
    'Tenant',
    'User'
]


# -----------------------------------------------------------------------------
# Policy reload helpers
# -----------------------------------------------------------------------------

_FIREWALL_INSTANCES: "weakref.WeakSet[EnhancedCognitiveFirewall]" = weakref.WeakSet()


def _register_firewall_instance(instance: EnhancedCognitiveFirewall) -> None:
    _FIREWALL_INSTANCES.add(instance)


def _read_policy_file(path: Optional[str]) -> Dict[str, Any]:
    if not path:
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            policy = json.load(f)
        return policy if isinstance(policy, dict) else {}
    except Exception as e:
        print(f"⚠️  Failed to load policy file '{path}': {e}")
        return {}


def reload_all_policies(policy_path: Optional[str] = None) -> Dict[str, Any]:
    """Reload policy for all live firewall instances."""
    policy = {}
    for fw in list(_FIREWALL_INSTANCES):
        policy = fw.reload_policy(policy_path) or policy
    return policy
