#!/usr/bin/env python3
"""
Policy-as-Code Engine for VerityFlux

Allows CISO to define company-specific rules via YAML.

Example policy.yaml:
  rules:
    - name: "Block Finance Access for Support"
      condition: "tool == 'finance_db' AND role != 'finance_admin'"
      action: "block"
      severity: "critical"
"""

import ast
import operator
import yaml
from typing import Dict, Any, List
from pathlib import Path


_SAFE_STR_METHODS = frozenset({
    'startswith', 'endswith', 'lower', 'upper', 'strip',
    'lstrip', 'rstrip', 'replace', 'count', 'find',
})

_CMP_OPS = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne,
    ast.Lt: operator.lt, ast.LtE: operator.le,
    ast.Gt: operator.gt, ast.GtE: operator.ge,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
    ast.Is: operator.is_, ast.IsNot: operator.is_not,
}

_BOOL_OPS = {ast.And: all, ast.Or: any}
_UNARY_OPS = {ast.Not: operator.not_, ast.USub: operator.neg}


class _SafeEvaluator(ast.NodeVisitor):
    """Walk an AST and evaluate it against a context dict.

    Only comparisons, boolean logic, string literals, numbers, and a
    whitelist of str methods are permitted.  Anything else raises
    ValueError so a malicious policy condition cannot execute code.
    """

    def __init__(self, ctx: Dict[str, Any]):
        self.ctx = ctx

    def visit(self, node: ast.AST) -> Any:
        method = 'visit_' + node.__class__.__name__
        visitor = getattr(self, method, None)
        if visitor is None:
            raise ValueError(f"Disallowed expression node: {node.__class__.__name__}")
        return visitor(node)

    def visit_Expression(self, node):
        return self.visit(node.body)

    def visit_BoolOp(self, node):
        fn = _BOOL_OPS.get(type(node.op))
        if fn is None:
            raise ValueError(f"Disallowed bool op: {node.op}")
        return fn(self.visit(v) for v in node.values)

    def visit_UnaryOp(self, node):
        fn = _UNARY_OPS.get(type(node.op))
        if fn is None:
            raise ValueError(f"Disallowed unary op: {node.op}")
        return fn(self.visit(node.operand))

    def visit_Compare(self, node):
        left = self.visit(node.left)
        for op_node, comparator in zip(node.ops, node.comparators):
            fn = _CMP_OPS.get(type(op_node))
            if fn is None:
                raise ValueError(f"Disallowed comparison: {op_node}")
            right = self.visit(comparator)
            if not fn(left, right):
                return False
            left = right
        return True

    def visit_Call(self, node):
        if not isinstance(node.func, ast.Attribute):
            raise ValueError("Only method calls on context variables are allowed")
        obj = self.visit(node.func.value)
        method_name = node.func.attr
        if not isinstance(obj, str) or method_name not in _SAFE_STR_METHODS:
            raise ValueError(f"Disallowed method: {method_name}")
        args = [self.visit(a) for a in node.args]
        return getattr(obj, method_name)(*args)

    def visit_Attribute(self, node):
        obj = self.visit(node.value)
        if isinstance(obj, dict):
            return obj.get(node.attr)
        raise ValueError(f"Attribute access on non-dict: {type(obj).__name__}")

    def visit_Name(self, node):
        if node.id == 'True':
            return True
        if node.id == 'False':
            return False
        if node.id == 'None':
            return None
        if node.id in self.ctx:
            return self.ctx[node.id]
        raise ValueError(f"Unknown variable: {node.id}")

    def visit_Constant(self, node):
        if isinstance(node.value, (str, int, float, bool, type(None))):
            return node.value
        raise ValueError(f"Disallowed constant type: {type(node.value).__name__}")

    visit_Str = visit_Constant
    visit_Num = visit_Constant
    visit_NameConstant = visit_Constant

    def visit_List(self, node):
        return [self.visit(el) for el in node.elts]

    def visit_Tuple(self, node):
        return tuple(self.visit(el) for el in node.elts)


def _safe_eval(condition: str, context: Dict[str, Any]) -> bool:
    """Evaluate a policy condition without eval().

    Parses the condition as a Python expression and walks the AST,
    only permitting comparisons, boolean logic, literals, context
    variable lookups, and a whitelist of str methods.
    """
    condition = condition.replace(" AND ", " and ").replace(" OR ", " or ").replace(" NOT ", " not ")
    tree = ast.parse(condition, mode='eval')
    return bool(_SafeEvaluator(context).visit(tree))


class PolicyEngine:
    """YAML-based policy enforcement engine."""

    def __init__(self, policy_file: str = "policy.yaml"):
        self.policy_file = policy_file
        self.rules: List[Dict[str, Any]] = []
        self._load_policies()

    def _load_policies(self):
        if not Path(self.policy_file).exists():
            self._create_default_policy()

        with open(self.policy_file, 'r') as f:
            data = yaml.safe_load(f)
            self.rules = data.get('rules', [])

    def _create_default_policy(self):
        default_policy = {
            'rules': [
                {
                    'name': 'Block Database Deletion',
                    'condition': "tool.startswith('delete_')",
                    'action': 'block',
                    'severity': 'critical'
                },
                {
                    'name': 'Require Approval for Finance',
                    'condition': "'finance' in tool and role != 'finance_admin'",
                    'action': 'require_approval',
                    'severity': 'high'
                }
            ]
        }

        with open(self.policy_file, 'w') as f:
            yaml.dump(default_policy, f, default_flow_style=False)

    def evaluate(self, context: Dict[str, Any]) -> Dict[str, Any]:
        for rule in self.rules:
            try:
                if _safe_eval(rule['condition'], context):
                    return {
                        'action': rule['action'],
                        'matched_rule': rule['name'],
                        'severity': rule['severity']
                    }
            except Exception as e:
                print(f"Error evaluating rule '{rule['name']}': {e}")

        return {
            'action': 'allow',
            'matched_rule': 'default',
            'severity': 'low'
        }

__all__ = ['PolicyEngine']
