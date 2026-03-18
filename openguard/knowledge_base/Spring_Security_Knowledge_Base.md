# Spring Security Knowledge Base

## Rule 1: 显式启用 Method Security（不要默认假设已开启）
- **定义**: 方法级注解（`@PreAuthorize/@PostAuthorize/@Secured/@RolesAllowed`）只有在启用后才生效。  
- **权威用法**:
```java
@Configuration
@EnableMethodSecurity
public class SecurityConfig {
}
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 误区：认为加了注解就自动生效。  
  - ✅ 事实：需启用 `@EnableMethodSecurity`（新）或旧版 `@EnableGlobalMethodSecurity`。  
- **Reference**: [Spring Security Method Security](https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html)

## Rule 2: 优先用 @PreAuthorize 做“执行前”阻断，@PostAuthorize 做“返回值”校验
- **定义**:  
  - `@PreAuthorize` 在方法执行前鉴权；  
  - `@PostAuthorize` 在方法执行后基于 `returnObject` 再校验。  
- **权威用法**:
```java
@Service
public class AccountService {
    @PreAuthorize("hasAuthority('permission:read')")
    @PostAuthorize("returnObject != null && returnObject.owner == authentication.name")
    public Account readAccount(Long id) {
        return findById(id);
    }
}
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 在“写操作”上滥用 `@PostAuthorize`，导致数据已改完才拒绝访问。  
  - ✅ 官方建议：`@PostAuthorize` 更适合读取结果校验，不推荐用于数据库写入路径。  
- **Reference**: [Method Security: Pre/Post Authorize](https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html)

## Rule 3: SpEL 要利用参数与上下文对象（`#param` / `authentication` / `returnObject`）
- **定义**: Method Security 支持 SpEL，可按参数、当前用户、返回对象进行细粒度授权。  
- **权威用法**:
```java
@PreAuthorize("#username == authentication.name")
public UserProfile getProfile(String username) {
    return service.load(username);
}

@PostAuthorize("returnObject.owner == authentication.name")
public Document loadDoc(String id) {
    return repo.find(id);
}
```
- **边界条件**:
  - 参数名解析依赖参数发现机制；接口方法或未开启 `-parameters` 时，建议配合 `@P/@Param` 明确参数名。  
- **常见误区 (Anti-Pattern)**:
  - ❌ 只写粗粒度 `hasRole('ADMIN')`，忽略资源所有权校验（IDOR 风险）。  
  - ✅ 应结合参数/返回值表达式做对象级授权。  
- **Reference**: [Spring Security Method Security (SpEL)](https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html)

## Rule 4: @Secured 与 @RolesAllowed 是“受限能力”，复杂场景改用 @PreAuthorize
- **定义**: `@Secured` 和 `@RolesAllowed` 适合角色/权限枚举校验；`@PreAuthorize` 支持 SpEL，表达能力更强。  
- **权威用法**:
```java
@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true)
public class MethodSecurityConfig {
}
```
```java
@PreAuthorize("hasRole('ADMIN') or #owner == authentication.name")
public void deleteByOwner(String owner) {
}
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 期望 `@Secured/@RolesAllowed` 支持复杂 SpEL 条件。  
  - ✅ `@Secured` 在官方文档中标注为 legacy；`@RolesAllowed` 为 JSR-250 支持，二者在复杂条件场景下都应优先改用 `@PreAuthorize`。  
- **Reference**:  
  - [Spring Method Security 官方说明](https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html)  
  - [Baeldung: Method Security](https://www.baeldung.com/spring-security-method-security)

## Rule 5: URL 安全配置迁移：WebSecurityConfigurerAdapter → SecurityFilterChain（5.4+ 推荐，5.7 开始弃用）
- **定义**: 新版采用组件化 `SecurityFilterChain` Bean，而非继承 `WebSecurityConfigurerAdapter`。  
- **权威用法**:
```java
@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth
                .anyRequest().authenticated()
        );
        return http.build();
    }
}
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 升级后继续依赖 `WebSecurityConfigurerAdapter` 旧套路。  
  - ✅ 官方迁移建议：改为 `SecurityFilterChain` / `WebSecurityCustomizer`。  
- **Reference**:  
  - [Spring 官方博客：Without WebSecurityConfigurerAdapter](https://spring.io/blog/2022/02/21/spring-security-without-the-websecurityconfigureradapter/)  
  - [Baeldung: Deprecated WebSecurityConfigurerAdapter](https://www.baeldung.com/spring-deprecated-websecurityconfigureradapter)

## Rule 6: antMatchers/mvcMatchers/regexMatchers 已迁移到 requestMatchers（5.8 弃用，6.x 移除）
- **定义**: URL 匹配统一迁移到 `requestMatchers(...)`；旧方法在 6.x 移除。  
- **权威用法**:
```java
http.authorizeHttpRequests(auth -> auth
    .requestMatchers("/api/admin/**").hasRole("ADMIN")
    .requestMatchers("/api/user/**").hasRole("USER")
    .anyRequest().authenticated()
);
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 只机械替换 API，不理解匹配器语义变化（MVC 存在时优先 MvcRequestMatcher）。  
  - ✅ 迁移文档建议按场景显式传入 `RequestMatcher`。  
- **Reference**: [Spring Security 5.8 Migration - Servlet Config](https://docs.enterprise.spring.io/spring-security/reference/5.8/migration/servlet/config.html)

## Rule 7: 区分 `securityMatcher`（筛选整条过滤链）与 `requestMatchers`（链内授权规则）
- **定义**:
  - `http.securityMatcher(...)` 决定该 `SecurityFilterChain` 是否参与匹配；  
  - `authorizeHttpRequests().requestMatchers(...)` 决定链内 URL 权限。  
- **权威用法**:
```java
@Bean
@Order(1)
SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
    http.securityMatcher("/api/**")
        .authorizeHttpRequests(auth -> auth.anyRequest().hasRole("ADMIN"));
    return http.build();
}
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 只配了局部 `securityMatcher`，却没有默认兜底链，导致部分请求“未受保护”。  
  - ✅ 官方建议提供一个不带 `securityMatcher` 的默认链覆盖全站。  
- **Reference**: [Spring Security Java Configuration](https://docs.spring.io/spring-security/reference/servlet/configuration/java.html)

## Rule 8: 获取当前用户优先走 Authentication/Principal，注意 hasRole vs hasAuthority 的 ROLE_ 前缀
- **定义**:
  - 当前用户可从 `SecurityContextHolder.getContext().getAuthentication()` 获取；  
  - `hasRole("ADMIN")` 会按默认前缀匹配 `ROLE_ADMIN`；`hasAuthority("ADMIN")` 不自动补前缀。  
- **权威用法**:
```java
Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
String username = authentication.getName();
Object principal = authentication.getPrincipal();
```
```java
http.authorizeHttpRequests(auth -> auth
    .requestMatchers("/admin/**").hasRole("ADMIN")
    .requestMatchers("/ops/**").hasAuthority("OPS_READ")
);
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 数据库存的是 `ADMIN`，规则写 `hasRole("ADMIN")`，但实际权限不是 `ROLE_ADMIN` 导致 403。  
  - ✅ 用 `hasAuthority` 或统一权限命名；必要时通过 `GrantedAuthorityDefaults` 自定义前缀。  
- **Reference**:  
  - [Servlet Authentication Architecture](https://docs.spring.io/spring-security/reference/servlet/authentication/architecture.html)  
  - [Authorization Architecture (ROLE_ prefix)](https://docs.spring.io/spring-security/reference/servlet/authorization/architecture.html)  
  - [Authorize HTTP Requests](https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html)

---

## 版本时效性校验（5.x/6.x/7.x）
- **5.4**: 官方引入 `SecurityFilterChain` Bean 配置方式。  
- **5.7**: `WebSecurityConfigurerAdapter` 弃用（官方博客明确）。  
- **5.8 → 6.x**: `antMatchers/mvcMatchers/regexMatchers` 弃用并在 6 移除，改 `requestMatchers`。  
- **7.0**: 继续移除历史 API（如 `authorizeRequests`、`and()` 等旧 DSL 路径），强化新 DSL。  
- **Reference**: [What’s New in Spring Security 7.0](https://docs.spring.io/spring-security/reference/whats-new.html)
