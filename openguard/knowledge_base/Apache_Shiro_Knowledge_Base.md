# Apache Shiro Knowledge Base

## Rule 1: 细粒度权限采用 WildcardPermission，并明确 `@RequiresPermissions` 逻辑
- **定义**: Shiro 权限通常采用 `资源:操作:实例` 格式，支持 `*` 与 `,`，并按蕴含关系判断；注解多值校验受 `logical` 控制（默认 AND）。
- **权威用法**:
```java
@RequiresPermissions("printer:print:123")
public void print() {
}

@RequiresPermissions(value = {"user:create", "user:update"}, logical = Logical.OR)
public void upsertUser() {
}

subject.checkPermission("user:*");
subject.checkPermission("printer:print:123");
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 把权限当作“字符串全等匹配”，忽略 `*`、`,`、尾段缺失的蕴含语义。
  - ❌ 默认认为 `@RequiresPermissions({"a","b"})` 是 OR。
  - ✅ `@RequiresPermissions` 多值默认是 AND，OR 必须显式声明；运行时由注解处理器按 `logical` 走断言式校验。
- **审计检查清单**:
  - **检测点**: 是否存在 `"*"` 全局授权、是否误用默认 AND/OR、是否出现过宽权限如 `resource:*`。
  - **风险等级**: 高。
  - **误报特征**: 仅在测试账号或临时管理端点中使用全通配符，且有额外网关限制。
  - **修复建议**: 改为最小权限粒度，显式声明 `logical`，关键接口改为实例级权限字符串。
- **Reference**:
  - https://shiro.apache.org/permissions.html
  - https://shiro.apache.org/authorization.html
  - https://javadoc.io/static/org.apache.shiro/shiro-core/1.4.1/org/apache/shiro/authz/annotation/RequiresPermissions.html
  - https://shiro.apache.org/static/2.0.0/shiro-core/xref/org/apache/shiro/authz/aop/PermissionAnnotationHandler.html

## Rule 2: `@RequiresRoles` 默认 AND，OR 需显式 `logical = Logical.OR`
- **定义**: 角色校验是“角色成员关系”判断，多角色默认 AND；OR 需主动配置。
- **权威用法**:
```java
@RequiresRoles({"admin", "auditor"})
public void exportAuditLog() {
}

@RequiresRoles(value = {"admin", "ops"}, logical = Logical.OR)
public void restartService() {
}
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 未配置 `logical` 却按 OR 设计权限模型，导致误拒绝。
  - ❌ 在动态角色体系中把角色名硬编码到核心业务方法上。
  - ✅ 变化频繁的授权策略优先沉到权限层（`@RequiresPermissions`），角色更多用于稳定职责分组。
- **审计检查清单**:
  - **检测点**: 多角色注解是否显式声明逻辑、是否存在硬编码角色名泛滥。
  - **风险等级**: 中。
  - **误报特征**: 静态组织架构下角色稳定，少量硬编码可接受。
  - **修复建议**: 对多角色场景统一加 `logical`；高变化策略改权限驱动并集中配置。
- **Reference**:
  - https://javadoc.io/static/org.apache.shiro/shiro-core/1.4.1/org/apache/shiro/authz/annotation/RequiresRoles.html
  - https://shiro.apache.org/static/2.0.0/shiro-core/xref/org/apache/shiro/authz/aop/RoleAnnotationHandler.html
  - https://shiro.apache.org/authorization.html

## Rule 3: 明确区分 `@RequiresUser` 与 `@RequiresAuthentication`
- **定义**:
  - `@RequiresUser`: 已登录或 RememberMe 均可通过。
  - `@RequiresAuthentication`: 必须当前会话完成强认证。
- **权威用法**:
```java
@RequiresUser
public ProfileView profile() {
    return service.getProfile();
}

@RequiresAuthentication
public void changePaymentPassword() {
    service.changePassword();
}
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 在改密、支付、转账等高敏接口上使用 `@RequiresUser`。
  - ✅ 高敏操作必须要求 `isAuthenticated()` 语义，并叠加权限校验（如 `@RequiresPermissions`）。
- **审计检查清单**:
  - **检测点**: 高价值操作是否仅用 `@RequiresUser`、是否缺少“二次登录”门槛。
  - **风险等级**: 高。
  - **误报特征**: 接口虽标注 `@RequiresUser`，但前置网关已做强认证并绑定短时令牌。
  - **修复建议**: 高敏接口统一改 `@RequiresAuthentication`，必要时叠加权限与风控校验。
- **Reference**:
  - https://javadoc.io/static/org.apache.shiro/shiro-core/1.4.1/org/apache/shiro/authz/annotation/RequiresUser.html
  - https://javadoc.io/static/org.apache.shiro/shiro-core/1.4.1/org/apache/shiro/authz/annotation/RequiresAuthentication.html
  - https://javadoc.io/static/org.apache.shiro/shiro-core/1.8.0/org/apache/shiro/subject/Subject.html
  - https://shiro.apache.org/authentication.html

## Rule 4: 过滤器链遵循 First Match Wins，链内按顺序执行并由过滤器决定是否继续
- **定义**: URL 规则按定义顺序匹配，首个命中即生效；链内过滤器按声明顺序执行，是否放行由各过滤器条件决定。
- **权威用法**:
```java
Map<String, String> chains = new LinkedHashMap<>();
chains.put("/login", "anon");
chains.put("/admin/**", "authc, roles[admin]");
chains.put("/report/**", "authc, perms[report:read]");
chains.put("/**", "authc");
shiroFilterFactoryBean.setFilterChainDefinitionMap(chains);
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 把 `/**` 放在前面，吞掉后续精细规则。
  - ❌ 使用无序 `Map` 导致规则顺序漂移。
  - ✅ 使用 `LinkedHashMap` 并将兜底规则放在最后。
- **审计检查清单**:
  - **检测点**: 是否存在前置广匹配规则、`anon`/`authc`/`roles`/`perms` 顺序是否符合策略。
  - **风险等级**: 高。
  - **误报特征**: 仅在单路径 PoC 中使用 `/**` 前置，且无生产发布。
  - **修复建议**: 重排链定义顺序，先具体后泛化，最后兜底；固定使用有序集合。
- **Reference**:
  - https://shiro.apache.org/web.html
  - https://shiro.apache.org/static/2.0.0/shiro-support/shiro-spring/xref/org/apache/shiro/spring/web/ShiroFilterFactoryBean.html

## Rule 5: 编程式鉴权区分 `isPermitted`（布尔）与 `checkPermission`（异常）
- **定义**:
  - `isPermitted(...)` 返回布尔值，适合页面分支和提示逻辑。
  - `checkPermission(...)` 失败抛 `AuthorizationException`（常见为 `UnauthorizedException`），适合关键业务断言。
- **权威用法**:
```java
if (subject.isPermitted("order:refund:1001")) {
    view.enableRefund();
}

subject.checkPermission("order:refund:1001");
service.refund("1001");
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 只在前端做 `isPermitted`，后端服务入口不做 `checkPermission`。
  - ❌ `isPermitted` 为 false 后仍继续执行敏感逻辑。
  - ✅ 核心写操作统一用 `checkPermission` 做后端硬门禁。
- **审计检查清单**:
  - **检测点**: 敏感接口是否仅依赖前端按钮控制、后端是否缺少异常式鉴权断言。
  - **风险等级**: 高。
  - **误报特征**: 后端已由统一 AOP 注解覆盖，业务层无显式 `checkPermission` 但并非缺失鉴权。
  - **修复建议**: 在统一切面或服务入口补齐断言式鉴权，保证失败即中断。
- **Reference**:
  - https://javadoc.io/static/org.apache.shiro/shiro-core/1.8.0/org/apache/shiro/subject/Subject.html
  - https://shiro.apache.org/authorization.html

## Rule 6: `AuthorizingRealm` 授权缓存必须配套失效策略
- **定义**: `doGetAuthorizationInfo` 回源获取授权数据后可进入缓存；角色/权限变化时应主动失效缓存，并覆盖单用户与批量变更场景。
- **权威用法**:
```java
public class UserRealm extends AuthorizingRealm {
    @Override
    protected AuthorizationInfo doGetAuthorizationInfo(PrincipalCollection principals) {
        return authorizationService.load(principals);
    }

    public void refreshOneUser(PrincipalCollection principals) {
        clearCachedAuthorizationInfo(principals);
    }
}
```
- **常见误区 (Anti-Pattern)**:
  - ❌ 修改角色/权限后不清缓存，导致旧授权持续生效。
  - ❌ 直接 `getAuthorizationCache().clear()` 未判空，触发空指针。
  - ✅ 授权变更流程中绑定“缓存失效步骤”，并对缓存对象判空。
- **审计检查清单**:
  - **检测点**: 权限变更链路是否触发缓存失效、Realm 是否配置可用 CacheManager。
  - **风险等级**: 中。
  - **误报特征**: 系统明确关闭授权缓存，每次都实时回源查询。
  - **修复建议**: 接入缓存时同步实现单用户与批量失效策略，避免脏授权窗口。
- **Reference**:
  - https://shiro.apache.org/static/2.0.0/shiro-core/xref/org/apache/shiro/realm/AuthorizingRealm.html
  - https://javadoc.io/static/org.apache.shiro/shiro-core/1.4.1/org/apache/shiro/realm/AuthorizingRealm.html
