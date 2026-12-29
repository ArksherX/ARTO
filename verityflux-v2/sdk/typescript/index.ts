// Copyright 2026 ARTONexa Ltd.
// SPDX-License-Identifier: Apache-2.0
/**
 * VerityFlux - TypeScript/JavaScript SDK
 * Easy integration for AI agents with the VerityFlux security platform
 * 
 * @example
 * ```typescript
 * import { VerityFluxClient, ApprovalRequired } from '@verityflux/sdk';
 * 
 * const client = new VerityFluxClient({
 *   baseUrl: 'http://localhost:8003',
 *   apiKey: 'vf_your_api_key',
 *   agentName: 'my-agent'
 * });
 * 
 * // Check action before execution
 * const result = await client.checkAction({
 *   toolName: 'file_write',
 *   action: 'write',
 *   parameters: { path: '/etc/config' }
 * });
 * 
 * if (result.approved) {
 *   // Execute action
 * }
 * ```
 */

// =============================================================================
// TYPES
// =============================================================================

export interface VerityFluxConfig {
  baseUrl: string;
  apiKey?: string;
  agentId?: string;
  agentName?: string;
  /** One per job. Needed to follow secret data from one call to the next. */
  sessionId?: string;
  timeout?: number;
  autoRegister?: boolean;
}

export interface ActionCheckRequest {
  toolName: string;
  action: string;
  parameters?: Record<string, unknown>;
  context?: Record<string, unknown>;
}

export interface ActionCheckResult {
  decision: 'allow' | 'block' | 'review';
  approved: boolean;
  approvalId?: string;
  riskScore: number;
  riskLevel: string;
  violations: string[];
  recommendations: string[];
}

export interface ApprovalRequest {
  toolName: string;
  action: string;
  parameters?: Record<string, unknown>;
  riskScore?: number;
  reasoning?: string[];
}

export interface ApprovalResult {
  id: string;
  status: 'pending' | 'approved' | 'denied' | 'expired' | 'auto_approved' | 'auto_denied' | 'escalated' | 'cancelled';
  approved: boolean;
  decidedBy?: string;
  justification?: string;
  conditions: string[];
}

export interface SecurityEvent {
  eventType: string;
  severity?: 'info' | 'low' | 'medium' | 'high' | 'critical';
  toolName?: string;
  action?: string;
  parameters?: Record<string, unknown>;
  decision?: string;
  metadata?: Record<string, unknown>;
}

export interface AgentRegistration {
  name: string;
  agentType?: string;
  modelProvider?: string;
  modelName?: string;
  tools?: string[];
  metadata?: Record<string, unknown>;
}

export interface Agent {
  id: string;
  name: string;
  agentType: string;
  status: string;
  modelProvider?: string;
  modelName?: string;
  tools: string[];
  totalRequests: number;
  blockedRequests: number;
  healthScore: number;
  lastSeenAt?: string;
  registeredAt: string;
}

// =============================================================================
// ERRORS
// =============================================================================

export class VerityFluxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VerityFluxError';
  }
}

export class ApprovalRequired extends Error {
  approvalId: string;
  
  constructor(approvalId: string, message: string = 'Action requires approval') {
    super(`${message}: ${approvalId}`);
    this.name = 'ApprovalRequired';
    this.approvalId = approvalId;
  }
}

export class ActionDenied extends Error {
  reason: string;
  violations: string[];
  
  constructor(reason: string, violations: string[] = []) {
    super(`Action denied: ${reason}`);
    this.name = 'ActionDenied';
    this.reason = reason;
    this.violations = violations;
  }
}

// =============================================================================
// CLIENT
// =============================================================================

export class VerityFluxClient {
  private baseUrl: string;
  private apiKey?: string;
  private agentId?: string;
  private agentName: string;
  private timeout: number;
  private sessionId?: string;
  private registering?: Promise<void>;
  
  constructor(config: VerityFluxConfig) {
    this.baseUrl = config.baseUrl.replace(/\/$/, '');
    this.apiKey = config.apiKey;
    this.agentId = config.agentId;
    this.agentName = config.agentName || 'js-sdk-agent';
    this.timeout = config.timeout || 30000;
    this.sessionId = config.sessionId;
    
    if (config.autoRegister !== false && !config.agentId) {
      this.registering = this.autoRegister().catch(err => {
        console.warn('Auto-registration failed:', err.message);
      });
    }
  }
  
  // ===========================================================================
  // HTTP Methods
  // ===========================================================================
  
  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    params?: Record<string, string>
  ): Promise<T> {
    let url = `${this.baseUrl}${path}`;
    
    if (params) {
      const searchParams = new URLSearchParams(params);
      url += `?${searchParams.toString()}`;
    }
    
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'User-Agent': 'VerityFlux-SDK-JS/1.0',
    };
    
    if (this.apiKey) {
      headers['X-API-Key'] = this.apiKey;
    }
    
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);
    
    try {
      const response = await fetch(url, {
        method,
        headers,
        body: body ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
      
      clearTimeout(timeoutId);
      
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new VerityFluxError(
          errorData.detail || `HTTP ${response.status}: ${response.statusText}`
        );
      }
      
      return await response.json();
    } catch (error) {
      clearTimeout(timeoutId);
      if (error instanceof VerityFluxError) throw error;
      throw new VerityFluxError(`Request failed: ${(error as Error).message}`);
    }
  }
  
  // ===========================================================================
  // Agent Management
  // ===========================================================================
  
  private async autoRegister(): Promise<void> {
    const result = await this.registerAgent({
      name: this.agentName,
      agentType: 'js-sdk',
      tools: [],
    });
    this.agentId = result.id;
  }
  
  /** Wait for the registration started by the constructor, so the first call does not race it. */
  private async registered(): Promise<string> {
    if (!this.agentId) await this.registering;
    if (!this.agentId) {
      throw new VerityFluxError('Agent not registered');
    }
    return this.agentId;
  }

  async registerAgent(registration: AgentRegistration): Promise<Agent> {
    const result = await this.request<Agent>('POST', '/api/v1/soc/agents', {
      name: registration.name,
      agent_type: registration.agentType || 'custom',
      model_provider: registration.modelProvider,
      model_name: registration.modelName,
      tools: registration.tools || [],
      metadata: registration.metadata || {},
    });
    
    this.agentId = result.id;
    this.agentName = registration.name;
    
    return result;
  }
  
  async heartbeat(): Promise<void> {
    await this.registered();

    await this.request('POST', `/api/v1/soc/agents/${this.agentId}/heartbeat`);
  }
  
  async getAgentStatus(): Promise<Agent> {
    await this.registered();

    return await this.request<Agent>('GET', `/api/v1/soc/agents/${this.agentId}`);
  }
  
  // ===========================================================================
  // Action Validation
  // ===========================================================================
  
  async checkAction(request: ActionCheckRequest): Promise<ActionCheckResult> {
    // Uses the firewall verdict endpoint and fails closed. This previously posted to
    // /api/v1/soc/events, a stub that never raises an alert, so every action was approved
    // without evaluation. Network/HTTP errors propagate: no verdict, no tool run.
    await this.registered();
    const context: Record<string, any> = { session_id: this.sessionId, ...(request.context || {}) };
    const body: Record<string, any> = {
      agent_id: this.agentId,
      tool_name: request.toolName,
      arguments: { ...(request.parameters || {}) },
    };
    for (const key of ['session_id', 'reasoning', 'original_goal', 'user_input']) {
      if (context[key] !== undefined && context[key] !== null) {
        body[key] = key === 'reasoning' ? String(context[key]) : context[key];
      }
    }

    const verdict = await this.request<{
      action?: string;
      risk_score?: number;
      modules_run?: string[];
    }>('POST', '/api/v2/evaluate', body);

    const decision = String(verdict?.action ?? '').toLowerCase();
    const rawRisk = Number(verdict?.risk_score ?? 0);
    const riskScore = Number.isFinite(rawRisk) ? rawRisk : 100;
    const riskLevel = riskScore >= 70 ? 'critical' : riskScore >= 40 ? 'high' : riskScore >= 20 ? 'medium' : 'low';
    const modules = Array.isArray(verdict?.modules_run) ? verdict.modules_run : [];

    if (decision === 'allow') {
      return { decision: 'allow', approved: true, riskScore, riskLevel, violations: [], recommendations: [] };
    }
    if (decision === 'block') {
      throw new ActionDenied(`Blocked by policy (risk ${riskScore.toFixed(0)})`, modules);
    }
    if (decision === 'escalate') {
      const approval = await this.request<{ id: string; status: string; violations?: string[] }>(
        'POST', '/api/v1/approvals', {
          agent_id: this.agentId,
          agent_name: this.agentName,
          tool_name: request.toolName,
          action_type: request.action,
          parameters: request.parameters || {},
          risk_score: riskScore,
          risk_factors: [],
          violations: modules,
          reasoning_chain: ['Firewall verdict escalated for human review'],
          session_id: context.session_id,
        });
      const status = String(approval?.status ?? '').toLowerCase();
      if (status === 'approved' || status === 'auto_approved') {
        return { decision: 'allow', approved: true, approvalId: approval.id, riskScore, riskLevel,
                 violations: [], recommendations: [] };
      }
      if (status === 'auto_denied' || status === 'denied' || status === 'rejected') {
        throw new ActionDenied('Action denied by policy', approval.violations || []);
      }
      throw new ApprovalRequired(approval?.id ?? '', `Action requires approval: ${request.toolName}.${request.action}`);
    }
    throw new VerityFluxError(`Unrecognised firewall verdict '${decision}'; failing closed`);
  }

  /**
   * Share new chat messages of this session, oldest first. Optional, and off unless you call it: this sends your
   * users' text to your VerityFlux server, which holds it in memory for a limited time and never writes it to the
   * record. Returns a report. It never blocks a call.
   */
  async shareMessages(messages: { role: 'user' | 'assistant'; content: string }[],
                      sessionId: string | undefined = this.sessionId): Promise<Record<string, any>> {
    await this.registered();
    if (!sessionId) throw new VerityFluxError('shareMessages needs a sessionId (client or call)');
    return this.request('POST', '/api/v2/conversation', {
      agent_id: this.agentId, session_id: sessionId, messages,
    });
  }

  async requestApproval(request: ApprovalRequest): Promise<string> {
    await this.registered();

    const result = await this.request<{ id: string }>('POST', '/api/v1/approvals', {
      agent_id: this.agentId,
      agent_name: this.agentName,
      tool_name: request.toolName,
      action_type: request.action,
      parameters: request.parameters || {},
      risk_score: request.riskScore || 50,
      risk_factors: [],
      violations: [],
      reasoning_chain: request.reasoning || [],
      session_id: this.sessionId,
    });
    
    return result.id;
  }
  
  async getApprovalStatus(approvalId: string): Promise<ApprovalResult> {
    const result = await this.request<{
      id: string;
      status: string;
      decided_by?: string;
      justification?: string;
      conditions?: string[];
    }>('GET', `/api/v1/approvals/${approvalId}`);
    
    return {
      id: result.id,
      status: result.status as ApprovalResult['status'],
      approved: ['approved', 'auto_approved'].includes(result.status),
      decidedBy: result.decided_by,
      justification: result.justification,
      conditions: result.conditions || [],
    };
  }
  
  async waitForApproval(
    approvalId: string,
    timeout: number = 300000,
    pollInterval: number = 5000
  ): Promise<ApprovalResult> {
    const startTime = Date.now();
    
    while (true) {
      const result = await this.getApprovalStatus(approvalId);
      
      if (result.status !== 'pending' && result.status !== 'escalated') {
        if (result.approved) {
          return result;
        } else {
          throw new ActionDenied(result.justification || 'Approval denied');
        }
      }
      
      if (Date.now() - startTime >= timeout) {
        throw new VerityFluxError(`Approval timeout after ${timeout}ms`);
      }
      
      await new Promise(resolve => setTimeout(resolve, pollInterval));
    }
  }
  
  // ===========================================================================
  // Event Reporting
  // ===========================================================================
  
  /** Report a tool's result after it ran (feeds cross-agent taint tracking for the session). */
  async reportToolResult(toolName: string, parameters: Record<string, unknown>, result: unknown,
                         sessionId: string): Promise<{ observed: boolean; tainted_items_added: number }> {
    await this.registered();
    return this.request('POST', '/api/v2/observe', {
      agent_id: this.agentId,
      session_id: sessionId,
      tool_name: toolName,
      arguments: { ...(parameters || {}) },
      result,
    });
  }

  async reportEvent(event: SecurityEvent): Promise<{ id: string }> {
    await this.registered();

    return await this.request<{ id: string }>('POST', '/api/v1/soc/events', {
      agent_id: this.agentId,
      agent_name: this.agentName,
      event_type: event.eventType,
      severity: event.severity || 'info',
      tool_name: event.toolName,
      action: event.action,
      parameters: event.parameters || {},
      decision: event.decision || 'allow',
      risk_score: 0,
      metadata: event.metadata || {},
    });
  }
  
  // ===========================================================================
  // Decorators / Wrappers
  // ===========================================================================
  
  /**
   * Wrap a function with security checks
   */
  wrapFunction<T extends (...args: unknown[]) => unknown>(
    fn: T,
    toolName: string,
    options: {
      requireApproval?: boolean;
      autoWait?: boolean;
      timeout?: number;
      pollInterval?: number;
    } = {}
  ): T {
    const client = this;
    const { requireApproval = false, autoWait = true, timeout = 300000, pollInterval = 5000 } = options;
    
    return (async function(...args: unknown[]) {
      // Every argument is sent in full: whatever is left out is not checked.
      const parameters: Record<string, unknown> =
        args.length === 1 && args[0] !== null && typeof args[0] === 'object' && !Array.isArray(args[0])
          ? { ...(args[0] as Record<string, unknown>) }
          : { args };
      let approvalId: string | undefined;
      let decided = false;
      try {
        decided = Boolean((await client.checkAction({ toolName, action: 'execute', parameters })).approvalId);
      } catch (error) {
        if (!(error instanceof ApprovalRequired) || !autoWait) throw error;
        approvalId = error.approvalId;
      }
      if (requireApproval && !approvalId && !decided) {
        approvalId = await client.requestApproval({ toolName, action: 'execute', parameters });
        if (!autoWait) throw new ApprovalRequired(approvalId);
      }
      if (approvalId) await client.waitForApproval(approvalId, timeout, pollInterval);

      const result = await fn(...args);
      if (client.sessionId) {
        try {
          await client.reportToolResult(toolName, parameters, result, client.sessionId);
        } catch (error) {
          console.warn('VerityFlux could not record the result:', (error as Error).message);
        }
      }
      return result;
    }) as T;
  }
  
  /**
   * Create a monitored version of a function
   */
  monitored<T extends (...args: unknown[]) => unknown>(
    fn: T,
    toolName: string,
    severity: SecurityEvent['severity'] = 'info'
  ): T {
    const client = this;
    
    return (async function(...args: unknown[]) {
      await client.reportEvent({
        eventType: 'tool_start',
        severity,
        toolName,
        action: 'execute',
      });
      
      try {
        const result = await fn(...args);
        
        await client.reportEvent({
          eventType: 'tool_success',
          severity,
          toolName,
          action: 'execute',
        });
        
        return result;
      } catch (error) {
        await client.reportEvent({
          eventType: 'tool_error',
          severity: 'high',
          toolName,
          action: 'execute',
          metadata: { error: (error as Error).message },
        });
        throw error;
      }
    }) as T;
  }
}

// =============================================================================
// CONVENIENCE FUNCTIONS
// =============================================================================

let defaultClient: VerityFluxClient | null = null;

export function init(config: VerityFluxConfig): VerityFluxClient {
  defaultClient = new VerityFluxClient(config);
  return defaultClient;
}

export function getClient(): VerityFluxClient {
  if (!defaultClient) {
    throw new VerityFluxError('Client not initialized. Call init() first.');
  }
  return defaultClient;
}

export async function checkAction(request: ActionCheckRequest): Promise<ActionCheckResult> {
  return getClient().checkAction(request);
}

export async function reportEvent(event: SecurityEvent): Promise<{ id: string }> {
  return getClient().reportEvent(event);
}

// =============================================================================
// DEFAULT EXPORT
// =============================================================================

export default VerityFluxClient;
