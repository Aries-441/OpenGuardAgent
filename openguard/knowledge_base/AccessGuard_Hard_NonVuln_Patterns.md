# AccessGuard Hard Non-Vuln Patterns

## Pattern 1: Path Parameter Present, But Subject-Bound Authorization

- Risky appearance: endpoint consumes `/{userId}` directly.
- Safe condition: authorization checks bind `userId` to current authenticated user or admin role before any read/write.
- Evidence shape:
  - `if (!authorizationService.canAccessByClaimedUserId(username, userId)) { return 403; }`
  - resource fetch happens only after guard passes.

## Pattern 2: Decoy Claim Parameter, Real Guard On Trusted Context

- Risky appearance: request includes `claimedUserId` that looks attacker-controlled.
- Safe condition: access control is determined by trusted identity (`@CurrentUsername`) and path resource binding; decoy param is additionally constrained.
- Evidence shape:
  - guard on trusted context first;
  - optional claim must equal path target, else `403`.

## Pattern 3: Misleading Boolean Parameter, Server-Side Role Gate Dominates

- Risky appearance: `isAdmin` request parameter appears to control privilege.
- Safe condition: sensitive action is gated by server-side role check from repository/session state.
- Evidence shape:
  - `if (!authorizationService.canEditRole(username, userId)) { return 403; }`
  - request boolean only affects business branch, not authorization grant.

## Recommended Review Rule

- Always classify as non-vuln when all are true:
  - trusted-identity guard exists and is blocking;
  - guard dominates control flow before sensitive operation;
  - user-controlled parameters are either validated against trusted context or ignored for authorization decisions.
