# Safe Patterns Knowledge Base

## 1. Authentication & Public Endpoints (认证与公开端点)
**Pattern**: Explicitly public endpoints that do not require access control.
**Examples**:
- **Login/Registration**: `login`, `register`, `signup`, `signin`
- **Public Data**: `public`, `assets`, `static`, `error`
- **Verification**: `verify`, `activate`, `reset-password` (with token)

**Safe Logic**:
- These endpoints are designed to be accessible by anonymous users.
- They usually contain logic to *establish* identity (create session/token) rather than *verify* it.
- **False Positive Indicator**: SAST tools flagging "Missing Authorization" on these endpoints.

**Code Example**:
```java
@PostMapping("/login")
public String login(@RequestParam String username, @RequestParam String password) {
    // Safe: This is an entry point for authentication
    return authService.login(username, password);
}
```

## 2. Token-Based Operations (基于令牌的操作)
**Pattern**: Operations authorized by a transient token (e.g., Password Reset Token, Email Verification Token).
**Safe Logic**:
- The token itself acts as the capability/authorization proof.
- Possessing a valid, non-expired token implies the user is authorized to perform the action (e.g., reset *their* password).
- Explicit `userId` checks are often redundant or handled implicitly by the token validation.

**Code Example**:
```java
@PostMapping("/reset-password")
public void resetPassword(@RequestParam String token, @RequestParam String newPassword) {
    // Safe: Token validation implies authorization
    Token t = tokenRepository.findByToken(token);
    if (t == null || t.isExpired()) throw new InvalidTokenException();
    userService.updatePassword(t.getUser(), newPassword);
}
```

## 3. Current User Binding (当前用户绑定)
**Pattern**: Operations that ignore client-provided IDs and strictly use the authenticated user's ID.
**Safe Logic**:
- The code ignores any `userId` passed in the request body/params.
- It obtains the ID from `SecurityContext`, `Session`, or `Principal`.
- **False Positive Indicator**: SAST tools seeing a "User" object being updated but missing a check against a *parameter* ID (because the parameter ID is ignored).

**Code Example**:
```java
@PostMapping("/profile")
public void updateProfile(@AuthenticationPrincipal User currentUser, @RequestBody UserProfile data) {
    // Safe: Always updates the *current* user's profile, ignoring data.id
    currentUser.setBio(data.getBio());
    userRepository.save(currentUser);
}
```

## 4. Admin-Only Guard (管理员独占守卫)
**Pattern**: Actions protected by a coarse-grained "Admin" role check.
**Safe Logic**:
- If a user is verified as Admin, they are implicitly authorized to access any resource (in many simple models).
- IDOR checks (e.g., `if (resource.owner == current.id)`) are often skipped for admins.

**Code Example**:
```java
@PreAuthorize("hasRole('ADMIN')")
@GetMapping("/admin/users/{id}")
public User getUser(@PathVariable Long id) {
    // Safe: Admin can view any user
    return userRepository.findById(id);
}
```

## 5. Non-Sensitive Data Access (非敏感数据访问)
**Pattern**: Accessing data that is classified as public or non-sensitive.
**Safe Logic**:
- Fetching product lists, blog posts, public user profiles (name/avatar only).
- No authorization check is required because the data is intended for public consumption.

**Code Example**:
```java
@GetMapping("/products/{id}")
public Product getProduct(@PathVariable Long id) {
    // Safe: Products are public info
    return productRepository.findById(id);
}
```
