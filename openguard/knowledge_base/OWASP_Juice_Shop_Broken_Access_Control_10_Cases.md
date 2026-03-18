# OWASP Juice Shop: Broken Access Control (越权/访问控制缺失) 10大经典案例分析

本文档深入分析了 OWASP Juice Shop 项目中 10 个关于 **"Broken Access Control" (越权/访问控制缺失)** 的真实漏洞案例，提炼了其背后的业务逻辑漏洞原理，并将其迁移为 Java Spring Boot 场景下的代码审计示例。

---

# Case 1: Admin Section (未授权访问管理后台)

## 1. 业务场景 (Business Context)
在一个电商系统中，存在一个 `/administration` 管理后台，用于查看所有注册用户详情、删除恶意反馈或查看系统日志。该功能理应仅限拥有 `admin` 权限的用户访问。

## 2. 漏洞原理 (Vulnerability Logic)
在 Juice Shop 中，管理后台的某些 API 接口（如 `/rest/admin/application-configuration` 或前端路由 `/administration`）虽然前端入口对普通用户隐藏，但后端 **完全未校验请求者的角色**。
攻击者只需通过猜解 URL 或分析前端 JS 代码找到管理页面路径，直接访问即可绕过前端限制，进入管理后台并操作敏感功能。

## 3. 典型代码模式 (Java Spring Boot 等价版)
### ❌ 漏洞代码 (Vulnerable)
```java
// 错误：依赖前端隐藏入口，后端未做角色校验
@GetMapping("/admin/dashboard")
public String getAdminDashboard() {
    return "admin_dashboard";
}
```

### ✅ 修复代码 (Secure)
```java
// 修复：强制要求 ADMIN 角色
@PreAuthorize("hasRole('ADMIN')")
@GetMapping("/admin/dashboard")
public String getAdminDashboard() {
    return "admin_dashboard";
}
```

## 4. 审计关键词 (Audit Keywords)
*   `@RequestMapping` 路径包含 `/admin`, `/manage`, `/config`
*   方法或类上缺少 `@PreAuthorize`, `@Secured`, `@RolesAllowed`
*   `SecurityConfig` 中未配置 `.antMatchers("/admin/**").hasRole("ADMIN")`

---

# Case 2: Basket Manipulation (越权操作他人购物车)

## 1. 业务场景 (Business Context)
用户在浏览商品时，可以将商品加入购物车。后端数据库通过 `Basket` 表存储购物车信息，每个 `Basket` 关联一个 `UserId`。

## 2. 漏洞原理 (Vulnerability Logic)
在 Juice Shop 中，向购物车添加商品的 API 接口（如 `POST /api/BasketItems`）允许客户端在请求体中直接指定 `BasketId`。
后端直接信任客户端提交的 `BasketId`，并未校验该 ID 是否属于当前 Session 的登录用户。攻击者可以将 `BasketId` 修改为其他用户的 ID，从而向他人购物车添加商品，甚至通过遍历 ID 干扰所有用户的购物车。

## 3. 典型代码模式 (Java Spring Boot 等价版)
### ❌ 漏洞代码 (Vulnerable)
```java
@PostMapping("/basket/items")
public void addItem(@RequestBody BasketItem item) {
    // 错误：直接使用前端传入的 basketId 保存数据
    basketItemRepository.save(item);
}
```

### ✅ 修复代码 (Secure)
```java
@PostMapping("/basket/items")
public void addItem(@RequestBody BasketItem item) {
    Long currentUserId = userContext.getCurrentUserId();
    // 修复：强制查询当前用户的购物车，忽略前端传入的 basketId
    Basket basket = basketRepository.findByUserId(currentUserId)
        .orElseThrow(() -> new AccessDeniedException("Basket not found"));
    
    item.setBasket(basket);
    basketItemRepository.save(item);
}
```

## 4. 审计关键词 (Audit Keywords)
*   `@RequestBody` 绑定实体类中包含外键 ID (如 `basketId`)
*   直接调用 `save()` 而无所有权校验 (`entity.getUserId().equals(current)`)
*   RESTful API 中 ID 参数来自 URL 或 Body 但未被 Session 上下文覆盖

---

# Case 3: Five-Star Feedback (越权删除他人评论)

## 1. 业务场景 (Business Context)
系统允许用户提交商品评价（Feedback）。只有评论的作者本人或系统管理员才有权删除该评论。

## 2. 漏洞原理 (Vulnerability Logic)
删除反馈的 API 接口（`DELETE /api/Feedbacks/{id}`）仅根据 URL 中的 `id` 来定位并删除数据。
后端未检查“执行删除操作的用户”是否有权操作该条数据。任何注册用户（甚至匿名用户，取决于配置）都可以通过遍历 ID，发送 DELETE 请求来删除全站的五星好评。

## 3. 典型代码模式 (Java Spring Boot 等价版)
### ❌ 漏洞代码 (Vulnerable)
```java
@DeleteMapping("/feedbacks/{id}")
public void deleteFeedback(@PathVariable Long id) {
    // 错误：只根据 ID 删除，无权限检查
    feedbackRepository.deleteById(id);
}
```

### ✅ 修复代码 (Secure)
```java
@PreAuthorize("hasRole('ADMIN') or @securityService.isFeedbackOwner(#id, authentication.name)")
@DeleteMapping("/feedbacks/{id}")
public void deleteFeedback(@PathVariable Long id) {
    feedbackRepository.deleteById(id);
}
```

## 4. 审计关键词 (Audit Keywords)
*   `deleteById`, `delete` 方法调用
*   Controller 方法参数中仅有 `id` 而无 `Principal` 或 `Authentication`
*   缺少 `if (!isOwner && !isAdmin)` 形式的校验逻辑

---

# Case 4: View Basket (越权查看他人购物车)

## 1. 业务场景 (Business Context)
用户可以查看自己购物车中的商品列表。这通常通过 GET 请求实现。

## 2. 漏洞原理 (Vulnerability Logic)
API 接口 `GET /rest/basket/{id}` 允许通过 URL 参数访问特定购物车。
后端虽然可能检查了用户是否登录，但未校验请求的 `id` 是否与当前登录用户的购物车 ID 一致。攻击者通过枚举 `id`（1, 2, 3...）即可获取其他用户的购物车详情（包括商品、数量等隐私信息）。这是典型的 **IDOR (Insecure Direct Object Reference)** 漏洞。

## 3. 典型代码模式 (Java Spring Boot 等价版)
### ❌ 漏洞代码 (Vulnerable)
```java
@GetMapping("/basket/{id}")
public Basket getBasket(@PathVariable Long id) {
    // 错误：直接返回 ID 对应的购物车，未检查归属
    return basketRepository.findById(id).orElse(null);
}
```

### ✅ 修复代码 (Secure)
```java
@GetMapping("/basket")
public Basket getMyBasket() {
    // 修复：不接受 URL 参数，直接从 Session 获取当前用户的购物车
    Long userId = userContext.getCurrentUserId();
    return basketRepository.findByUserId(userId).orElseThrow();
}
```

## 4. 审计关键词 (Audit Keywords)
*   `@GetMapping("/{id}")` 模式
*   `findById(id)` 直接返回结果
*   未比对 `entity.getUserId()` 与 `session.getUserId()`

---

# Case 5: Forged Feedback (伪造他人身份提交评论)

## 1. 业务场景 (Business Context)
用户提交反馈时，后端会自动记录是谁提交的。

## 2. 漏洞原理 (Vulnerability Logic)
反馈提交接口 `POST /api/Feedbacks` 接受 JSON 数据。
后端采用了 **Mass Assignment (批量赋值)** 模式，直接将请求体映射为实体对象并保存。如果请求体中包含 `UserId` 或 `author` 字段，且后端未强制将其覆盖为当前登录用户，攻击者即可在 JSON 中指定 `{"UserId": 100, "comment": "I hate this!"}`，从而以 ID 为 100 的用户（可能是 CEO 或其他受害者）名义发布恶意评论。

## 3. 典型代码模式 (Java Spring Boot 等价版)
### ❌ 漏洞代码 (Vulnerable)
```java
@PostMapping("/feedback")
public Feedback createFeedback(@RequestBody Feedback feedback) {
    // 错误：直接信任前端传来的 User 信息
    return feedbackRepository.save(feedback);
}
```

### ✅ 修复代码 (Secure)
```java
@PostMapping("/feedback")
public Feedback createFeedback(@RequestBody FeedbackDTO feedbackDto) {
    Feedback feedback = new Feedback();
    feedback.setComment(feedbackDto.getComment());
    feedback.setRating(feedbackDto.getRating());
    
    // 修复：强制从 Session 设置作者，忽略前端输入
    feedback.setUser(userContext.getCurrentUser());
    return feedbackRepository.save(feedback);
}
```

## 4. 审计关键词 (Audit Keywords)
*   `@RequestBody` 直接绑定 Entity 类（而非 DTO）
*   Entity 类中包含 `userId`, `author`, `role` 等敏感字段且有 `setter`
*   保存前未重置 `user` 字段

---

# Case 6: User Credentials (越权获取他人凭证/PII)

## 1. 业务场景 (Business Context)
管理员需要查看用户列表进行维护。此功能涉及高度敏感的 PII（个人身份信息）和凭证数据。

## 2. 漏洞原理 (Vulnerability Logic)
Juice Shop 中存在一个 API `/rest/user/authentication-details`，用于返回包含所有用户邮箱、密码 Hash、密保问题等详细信息的列表。
虽然前端只有在管理员登录时才调用此 API，但后端接口本身 **缺少权限控制**。任何登录用户（甚至通过直接访问 URL）都可以触发此接口，导致全站用户凭证泄露。这是 **Missing Function Level Access Control** 的极端案例。

## 3. 典型代码模式 (Java Spring Boot 等价版)
### ❌ 漏洞代码 (Vulnerable)
```java
@GetMapping("/users/auth-details")
public List<UserAuthDetails> getAllUserAuthDetails() {
    // 错误：无 @PreAuthorize，任何人都可访问
    return userAuthRepository.findAll();
}
```

### ✅ 修复代码 (Secure)
```java
@PreAuthorize("hasRole('ADMIN')") // 修复：仅限管理员
@GetMapping("/users/auth-details")
public List<UserAuthDetailsDTO> getAllUserAuthDetails() {
    // 且应避免返回密码 Hash 等敏感字段
    return userAuthService.findAllSafe();
}
```

## 4. 审计关键词 (Audit Keywords)
*   返回 `List<User>` 或包含 password/hash 字段的方法
*   Controller 路径敏感但无权限注解
*   `findAll()` 暴露给非管理员接口

---

# Case 7: Deluxe Membership (逻辑绕过获取会员资格)

## 1. 业务场景 (Business Context)
系统提供付费的 "Deluxe" 会员服务。用户通常通过支付流程升级账户。

## 2. 漏洞原理 (Vulnerability Logic)
用户资料更新接口 `POST /api/Users` 或注册接口允许用户提交账户信息。
由于后端存在 **Mass Assignment** 漏洞，且未对 `role` 或 `membershipClass` 字段做白名单过滤，攻击者可以在注册或更新资料时，直接在 JSON 中添加 `{"role": "deluxe", "totpSecret": "..."}`。后端盲目接受这些字段，导致攻击者无需付费直接获得高级会员权限。

## 3. 典型代码模式 (Java Spring Boot 等价版)
### ❌ 漏洞代码 (Vulnerable)
```java
@PutMapping("/profile")
public User updateProfile(@RequestBody User updatedUser) {
    // 错误：直接更新整个对象，包括 role 字段
    return userRepository.save(updatedUser);
}
```

### ✅ 修复代码 (Secure)
```java
@PutMapping("/profile")
public User updateProfile(@RequestBody UserProfileDTO dto) {
    User user = userContext.getCurrentUser();
    // 修复：只允许更新非敏感字段
    user.setPhone(dto.getPhone());
    user.setAddress(dto.getAddress());
    // 严禁更新 role, membership 等字段
    return userRepository.save(user);
}
```

## 4. 审计关键词 (Audit Keywords)
*   更新/注册接口直接使用 Entity
*   `role`, `isAdmin`, `membership` 字段在 Entity 中可写
*   缺乏 DTO 转换层

---

# Case 8: Product Tampering (越权修改商品信息/价格)

## 1. 业务场景 (Business Context)
电商平台的商品信息（描述、价格、图片链接）应仅由运营人员或管理员修改。

## 2. 漏洞原理 (Vulnerability Logic)
商品管理接口 `PUT /api/Products/{id}` 用于更新商品详情。
Juice Shop 中，该接口未实施基于角色的访问控制（RBAC）。普通用户可以构造 API 请求，修改任意商品的描述（插入 XSS payload）或价格（改为 0.01 元）。这是典型的 **Vertical Privilege Escalation (垂直越权)**。

## 3. 典型代码模式 (Java Spring Boot 等价版)
### ❌ 漏洞代码 (Vulnerable)
```java
@PutMapping("/products/{id}")
public Product updateProduct(@PathVariable Long id, @RequestBody Product product) {
    // 错误：未检查用户是否为管理员
    return productRepository.save(product);
}
```

### ✅ 修复代码 (Secure)
```java
@PreAuthorize("hasRole('ADMIN')")
@PutMapping("/products/{id}")
public Product updateProduct(@PathVariable Long id, @RequestBody Product product) {
    return productRepository.save(product);
}
```

## 4. 审计关键词 (Audit Keywords)
*   `@PutMapping`, `@PostMapping` 涉及核心资源 (Product, Order)
*   公共 API (Public API) 却暴露了修改能力
*   缺失 `@PreAuthorize("hasRole('ADMIN')")`

---

# Case 9: GDPR Data Erasure (越权删除他人账户)

## 1. 业务场景 (Business Context)
根据 GDPR（通用数据保护条例），用户有权注销（删除）自己的账户。

## 2. 漏洞原理 (Vulnerability Logic)
系统提供账户删除接口 `DELETE /api/Users/{id}`。
虽然系统本意是允许用户删除 *自己* 的账户，但接口设计为接受 URL 参数 `id`。后端 **未校验** URL 中的 `id` 是否等于当前登录用户的 ID。攻击者可以登录自己的账号，然后发送 `DELETE /api/Users/1`，从而越权删除管理员或其他用户的账号。

## 3. 典型代码模式 (Java Spring Boot 等价版)
### ❌ 漏洞代码 (Vulnerable)
```java
@DeleteMapping("/users/{id}")
public void deleteUser(@PathVariable Long id) {
    // 错误：允许任意登录用户删除任意 ID 的账户
    userRepository.deleteById(id);
}
```

### ✅ 修复代码 (Secure)
```java
@DeleteMapping("/users/{id}")
public void deleteUser(@PathVariable Long id) {
    Long currentUserId = userContext.getCurrentUserId();
    // 修复：仅允许删除自己，或管理员操作
    if (!currentUserId.equals(id) && !userContext.isAdmin()) {
        throw new AccessDeniedException("Cannot delete other users");
    }
    userRepository.deleteById(id);
}
```

## 4. 审计关键词 (Audit Keywords)
*   `@DeleteMapping("/users/{id}")`
*   `deleteById(id)`
*   权限校验缺失：`!currentUserId.equals(id)`

---

# Case 10: Payback Time (越权为他人订单退款/操作)

## 1. 业务场景 (Business Context)
用户下单购买商品，系统计算总价并扣款。

## 2. 漏洞原理 (Vulnerability Logic)
此案例在 Juice Shop 中表现为 **Business Logic Flaw (业务逻辑漏洞)**，但常归类为访问控制的一种（对业务规则的控制失效）。
在添加商品到购物车或结算时，API 接受 `quantity` 参数。后端 **未校验数量必须为正整数**。
攻击者可以发送 `{"quantity": -10}`。系统计算总价为 `单价 * (-10) = 负数`。结算时，系统不仅不扣款，反而会向用户“退款”或增加余额，实现了“零元购”甚至“倒贴购”。

## 3. 典型代码模式 (Java Spring Boot 等价版)
### ❌ 漏洞代码 (Vulnerable)
```java
public void updateCart(Long itemId, int quantity) {
    // 错误：未校验 quantity 范围
    CartItem item = cartRepository.findById(itemId).get();
    item.setQuantity(quantity); // 允许设置为 -100
    cartRepository.save(item);
    // 结算逻辑：total += item.getPrice() * item.getQuantity(); // 结果变负
}
```

### ✅ 修复代码 (Secure)
```java
public void updateCart(Long itemId, int quantity) {
    // 修复：严格校验输入参数
    if (quantity <= 0) {
        throw new IllegalArgumentException("Quantity must be positive");
    }
    CartItem item = cartRepository.findById(itemId).get();
    item.setQuantity(quantity);
    cartRepository.save(item);
}
```

## 4. 审计关键词 (Audit Keywords)
*   涉及金额、数量、积分的计算逻辑
*   缺少边界检查：`quantity > 0`, `amount > 0`
*   直接使用乘法计算总价而无符号校验
