# 通用访问控制与业务逻辑漏洞知识库 (Java/Spring 版)

本知识库基于 DeepAudit 的通用漏洞定义，适配 Java Spring Boot 生态，用于指导 AccessGuard 进行更全面的访问控制审计。

## 1. 认证绕过 (Authentication Bypass)

认证绕过允许攻击者在不提供有效凭证的情况下访问系统。

### 危险模式 (Java/Spring)

#### JWT 验证缺失
```java
// 危险 - 未验证签名直接解析
String payload = new String(Base64.getDecoder().decode(token.split("\\.")[1]));
JSONObject claims = new JSONObject(payload);

// 危险 - 允许 none 算法 (jjwt 旧版)
Jwts.parser().parse(token); // 如果未强制设置 signingKey，某些库可能允许 none
```

#### 会话管理问题
```java
// 危险 - 使用简单的用户ID作为 Session Key
session.setAttribute("user_key", userId); 

// 危险 - 登录后未通过 rotate session 防御会话固定
// Spring Security 默认开启 sessionFixation().migrateSession()，但若手动实现需注意
request.getSession().setAttribute("user", user); 
```

#### 认证逻辑缺陷
```java
// 危险 - 仅通过前端传参判断管理员
if (user.isAdmin() || "true".equals(request.getParameter("isAdmin"))) {
    return adminService.getAllUsers();
}

// 危险 - 硬编码后门
if ("admin".equals(username) && "system_master_key".equals(password)) {
    return loginSuccess();
}
```

### 安全实践
1.  **使用成熟框架**：优先使用 Spring Security OAuth2 Resource Server 处理 JWT。
2.  **强制签名验证**：
    ```java
    // 安全 - 使用 Nimbus 或 jjwt 并强制验签
    JwtDecoder jwtDecoder = NimbusJwtDecoder.withPublicKey(publicKey).build();
    Jwt jwt = jwtDecoder.decode(token);
    ```
3.  **会话防护**：确保 Spring Security 的 `sessionManagement` 策略启用 `changeSessionId` 或 `migrateSession`。

---

## 2. 不安全的直接对象引用 (IDOR / BOLA)

IDOR 允许攻击者通过修改 API 参数（如 ID）访问其他用户的数据。

### 危险模式 (Java/Spring)

#### 直接使用 ID 访问资源
```java
// 危险 - 无所有权检查
@GetMapping("/api/orders/{orderId}")
public Order getOrder(@PathVariable Long orderId) {
    // 直接查询并返回，未检查该 orderId 是否属于当前登录用户
    return orderRepository.findById(orderId).orElseThrow();
}
```

#### 容易被枚举的 ID
使用自增整数 ID (`1001`, `1002`) 容易被遍历。

### 修复示例
```java
// 安全 - 业务层检查所有权
@GetMapping("/api/orders/{orderId}")
public Order getOrder(@PathVariable Long orderId) {
    String currentUsername = SecurityContextHolder.getContext().getAuthentication().getName();
    Order order = orderRepository.findById(orderId).orElseThrow();
    
    // 检查归属权
    if (!order.getOwner().getUsername().equals(currentUsername)) {
        throw new AccessDeniedException("无权访问此订单");
    }
    return order;
}

// 安全 - Spring Data JPA 自动过滤
// 使用 Spring Security Data 扩展或自定义 Repository 方法
@Query("select o from Order o where o.id = ?1 and o.owner.username = ?#{principal.username}")
Optional<Order> findByIdAndOwner(Long id);
```

---

## 3. 访问控制失效 (Broken Access Control)

用户执行了超出其角色权限的操作（越权）。

### 危险模式

#### 缺少方法级权限控制
```java
// 危险 - 管理员接口未加注解保护
@PostMapping("/admin/deleteUser")
public void deleteUser(@RequestParam Long userId) {
    userService.delete(userId);
}
```

#### 仅前端隐藏
后端接口完全开放，仅在前端页面通过 `v-if="isAdmin"` 隐藏按钮。

#### 垂直越权 (Privilege Escalation)
```java
// 危险 - 允许用户更新所有字段，包括角色
@PostMapping("/api/user/update")
public void updateUser(@RequestBody UserDTO userDto) {
    User user = getCurrentUser();
    // 自动映射，攻击者可在 JSON 中包含 "role": "ADMIN"
    BeanUtils.copyProperties(userDto, user); 
    userRepository.save(user);
}
```

### 修复示例
```java
// 安全 - 启用方法级安全
@PreAuthorize("hasRole('ADMIN')")
@PostMapping("/admin/deleteUser")
public void deleteUser(@RequestParam Long userId) {
    userService.delete(userId);
}

// 安全 - DTO 隔离
// UserUpdateDTO 中不包含 role 字段，或者手动 set 允许的字段
public void updateUser(@RequestBody UserUpdateDTO dto) {
    User user = getCurrentUser();
    user.setNickname(dto.getNickname());
    // 不设置 role
    userRepository.save(user);
}
```

---

## 4. 业务逻辑漏洞 (Business Logic Vulnerabilities)

### 常见模式

#### 价格/数量操纵
```java
// 危险 - 信任客户端传来的价格或未校验负数
@PostMapping("/checkout")
public void checkout(@RequestBody CartItem item) {
    // 攻击者传入 price: 0.01 或 quantity: -1
    paymentService.pay(item.getPrice().multiply(new BigDecimal(item.getQuantity())));
}
```

#### 流程绕过
```java
// 危险 - 直接访问最后一步
@GetMapping("/step3/confirm")
public void confirmOrder() {
    // 未检查 session 中是否已完成 step1 和 step2
    createOrder();
}
```

#### 竞态条件 (Race Condition)
```java
// 危险 - 检查与扣减非原子操作
public void useCoupon(Long couponId) {
    Coupon coupon = couponRepo.findById(couponId);
    if (coupon.getCount() > 0) {
        // 并发请求可能同时进入此处
        coupon.setCount(coupon.getCount() - 1);
        couponRepo.save(coupon);
    }
}
```

### 修复建议
1.  **服务端计算**：永远不要信任客户端提交的价格、折扣率。
2.  **输入校验**：使用 `@Min(1)` 等 Bean Validation 注解。
3.  **状态机控制**：使用 Session 或数据库状态字段严格控制流程顺序。
4.  **锁机制**：使用数据库悲观锁 `select ... for update` 或乐观锁 `@Version` 处理并发扣减。
    ```java
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from Coupon c where c.id = :id")
    Optional<Coupon> findByIdForUpdate(Long id);
    ```

---

## 5. 速率限制缺失 (Lack of Rate Limiting)

### 风险
- 暴力破解登录接口。
- 短信/邮件接口被滥用（短信轰炸）。
- 敏感数据遍历（配合 IDOR）。

### 修复建议 (Spring Boot)
使用 `Bucket4j` 或 Guava `RateLimiter`，或在网关层（Spring Cloud Gateway / Nginx）控制。

```java
// 示例：简单的拦截器限流
@Component
public class RateLimitInterceptor implements HandlerInterceptor {
    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        String ip = request.getRemoteAddr();
        Bucket bucket = buckets.computeIfAbsent(ip, this::createNewBucket);
        
        if (bucket.tryConsume(1)) {
            return true;
        } else {
            response.setStatus(429);
            return false;
        }
    }
}
```
