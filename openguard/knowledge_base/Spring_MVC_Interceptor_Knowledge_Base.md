# Spring MVC Interceptor Knowledge Base

## Rule 1: `preHandle` 返回值必须与阻断语义一致
- **定义**: `HandlerInterceptor.preHandle()` 在 Controller 执行前触发；返回 `true` 才会继续链路，返回 `false` 会中断后续拦截器与 Handler 调用。
- **权威用法**:
```java
@Override
public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
    if (!isAuthorized(request)) {
        response.sendError(HttpServletResponse.SC_FORBIDDEN);
        return false;
    }
    return true;
}
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 鉴权失败仅设置 `response.setStatus(403)`，却返回 `true`，导致业务 Handler 仍被执行。
  - ❌ 把核心鉴权放到 `postHandle` 才做，`@ResponseBody/ResponseEntity` 场景下响应可能已提交，无法再安全改写。
  - ✅ 拒绝请求时必须“响应写入 + 返回 false”或“抛异常交由统一异常链处理”，不要半阻断。
- **审计检查清单**:
  - **检测点**: `preHandle` 中鉴权失败分支是否明确 `return false`。
  - **风险等级**: 高。
  - **误报特征**: 仅做埋点或只读审计拦截器，不承担门禁职责。
  - **修复建议**: 将阻断逻辑收敛到 `preHandle`，并统一拒绝路径返回策略。
- **Reference**:
  - https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-servlet/handlermapping-interceptor.html
  - https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/web/servlet/HandlerInterceptor.html

## Rule 2: 路径匹配使用“API 前缀白名单 + 明确排除”，避免 `/*` 漏拦
- **定义**: 拦截规则通过 `addPathPatterns()` 与 `excludePathPatterns()` 组合决定；`/*` 与 `/**` 语义不同，错误使用会导致深层路径漏拦。
- **权威用法**:
```java
@Override
public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(authInterceptor)
            .addPathPatterns("/api/**")
            .excludePathPatterns("/api/public/**", "/api/auth/login");
}
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 使用 `/api/*` 误以为覆盖全部 API，实际只匹配单层路径。
  - ❌ 先配 `/**` 再大量后补 `exclude`，后续新增接口易被误放行。
  - ❌ 忽略 Spring 5.3+ `PathPattern` 差异（如 `**` 约束），迁移后出现非预期匹配。
  - ✅ 采用稳定 API 前缀（如 `/api/**`）作为主拦截面，公开端点仅做最小排除。
- **审计检查清单**:
  - **检测点**: 是否存在 `/*` 覆盖深层接口、是否存在过宽 `exclude`。
  - **风险等级**: 高。
  - **误报特征**: 仅演示工程或单层路由系统。
  - **修复建议**: 统一为 `/api/**` 风格，复核每个排除项的业务必要性。
- **Reference**:
  - https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-config/interceptors.html
  - https://spring.io/blog/2020/06/30/url-matching-with-pathpattern-in-spring-mvc/
  - https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-servlet/handlermapping-interceptor.html

## Rule 3: `preHandle` 异常中断走“单通道”，防止 403 处理冲突
- **定义**: 鉴权失败可在 `preHandle` 中直接写 403 并返回 `false`，也可抛异常交给 `HandlerExceptionResolver/@ControllerAdvice`；同一请求应固定单一拒绝通道。
- **权威用法**:
```java
@Override
public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
    if (!isAuthorized(request)) {
        throw new AccessDeniedException("Forbidden");
    }
    return true;
}
```
```java
@RestControllerAdvice
public class GlobalExceptionHandler {
    @ExceptionHandler(AccessDeniedException.class)
    @ResponseStatus(HttpStatus.FORBIDDEN)
    public Map<String, Object> handleDenied(AccessDeniedException ex) {
        return Map.of("code", 403, "message", "forbidden");
    }
}
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 同时 `sendError(403)` 又 `throw`，导致重复写响应或响应提交状态混乱。
  - ❌ 在 `postHandle` 抛安全异常期望稳定转 403，部分响应类型会出现双响应或不可预期行为。
  - ✅ 统一异常链路并做一致化错误体输出；若采用抛异常方案，需确保全局异常映射稳定覆盖 403。
- **审计检查清单**:
  - **检测点**: 是否同时存在“手写响应 + 抛异常”双路径。
  - **风险等级**: 中高。
  - **误报特征**: 历史兼容阶段短期并存且有充分测试覆盖。
  - **修复建议**: 固化单一拒绝策略，并为 401/403 建立统一错误模型。
- **Reference**:
  - https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-servlet/exceptionhandlers.html
  - https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/web/servlet/HandlerInterceptor.html

## Rule 4: 静态资源放行与 API 鉴权要分层配置
- **定义**: 拦截器应聚焦 API 鉴权边界，静态资源（如 `.js/.css`、WebJars）应按资源路由放行，避免前端资源加载失败或误放行业务接口。
- **权威用法**:
```java
@Override
public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(authInterceptor)
            .addPathPatterns("/api/**")
            .excludePathPatterns("/webjars/**", "/assets/**");
}
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 用后缀规则做主安全边界（如仅排除/匹配 `*.js`、`*.css`），可维护性与安全性都差。
  - ❌ 把 `addPathPatterns("/**")` 作为默认模板，后续排除规则扩散导致鉴权面不可控。
  - ✅ 通过“API 前缀拦截 + 资源路径放行”实现职责分离。
- **审计检查清单**:
  - **检测点**: 是否按资源目录而非文件后缀进行放行、是否存在 API 路径被误排除。
  - **风险等级**: 中高。
  - **误报特征**: 纯后端 API 服务无静态资源托管。
  - **修复建议**: 明确资源路由与 API 路由命名规范，减少交叉匹配。
- **Reference**:
  - https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-config/static-resources.html
  - https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-config/interceptors.html

## Rule 5: 用户上下文传递优先 `request.setAttribute`，`ThreadLocal` 必须清理
- **定义**: 拦截器解析出的用户信息可放入 `HttpServletRequest` 属性供 Controller 使用；若使用 `ThreadLocal`，必须在完成回调中清理以防线程复用串数据。
- **权威用法**:
```java
public class AuthInterceptor implements HandlerInterceptor {
    private static final ThreadLocal<User> CTX = new ThreadLocal<>();

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        User user = resolveUser(request);
        request.setAttribute("authUser", user);
        CTX.set(user);
        return true;
    }

    @Override
    public void afterCompletion(HttpServletRequest request, HttpServletResponse response, Object handler, Exception ex) {
        CTX.remove();
    }
}
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 只 `set` 不 `remove`，在线程池复用下可能发生跨请求用户污染。
  - ❌ 在 `postHandle` 做清理，异常流或异步流下可能遗漏。
  - ✅ `request attribute` 优先用于控制器内消费，`ThreadLocal` 仅在确有跨层需求时使用；异步请求需补充并发回调清理策略。
- **审计检查清单**:
  - **检测点**: `ThreadLocal` 是否在完成回调统一清理，异步场景是否覆盖并发回调清理。
  - **风险等级**: 高。
  - **误报特征**: 完全未使用线程池或已通过框架托管上下文生命周期。
  - **修复建议**: 增加统一清理模板与单元测试，验证异常分支也能回收。
- **Reference**:
  - https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/web/servlet/HandlerInterceptor.html
  - https://www.baeldung.com/spring-mvc-custom-handler-interceptor

## Rule 6: Interceptor 只做补充鉴权，主安全边界应在 Spring Security/Filter 链
- **定义**: Spring 官方明确提示拦截器并非理想主安全层，因其可能与注解控制器路径匹配产生偏差；核心认证授权应前置到 Security/Servlet Filter 链。
- **权威用法**:
```java
http.authorizeHttpRequests(auth -> auth
        .requestMatchers("/api/public/**").permitAll()
        .anyRequest().authenticated()
);
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 仅依赖 MVC Interceptor 承担所有安全职责。
  - ❌ 在多 `HandlerMapping`、多框架混用场景下忽略匹配边界差异。
  - ✅ Interceptor 适合做审计字段注入、租户上下文补充、轻量前置检查，不替代主鉴权。
- **审计检查清单**:
  - **检测点**: 是否存在“仅拦截器、无统一 Security 过滤链”架构。
  - **风险等级**: 高。
  - **误报特征**: 内网低风险 PoC 且有网关强鉴权前置。
  - **修复建议**: 将认证/授权主逻辑迁入 Security Filter Chain，拦截器保留为辅助层。
- **Reference**:
  - https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-servlet/handlermapping-interceptor.html
  - https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-config/interceptors.html
  - https://www.baeldung.com/spring-mvc-handlerinterceptor

---

## 版本时效性校验（Spring 5/6）
- **5.3**: `HandlerInterceptorAdapter` 开始弃用，建议直接实现 `HandlerInterceptor`。
- **5.3+**: Spring MVC 支持 `PathPattern`，与 `AntPathMatcher` 可并存，迁移时需复核路径规则。
- **6.x**: 继续沿用直接实现 `HandlerInterceptor` 的方式，路径匹配与异常链路需按新版本行为回归验证。
- **Reference**:
  - https://www.baeldung.com/spring-mvc-handlerinterceptor
  - https://spring.io/blog/2020/06/30/url-matching-with-pathpattern-in-spring-mvc/
