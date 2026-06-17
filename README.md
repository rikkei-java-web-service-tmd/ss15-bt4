# Phân tích bảo mật Spring Security - Phần 1

## 1. Vai trò và chức năng của UserDetailsService

### Định nghĩa
`UserDetailsService` là một interface cốt lõi trong Spring Security, chịu trách nhiệm **truy xuất thông tin người dùng** từ nguồn dữ liệu (database, LDAP, Active Directory, v.v.)

### Phương thức cốt lõi
```java
UserDetails loadUserByUsername(String username) throws UsernameNotFoundException;
```

### Chức năng chi tiết

| Chức năng | Mô tả |
|-----------|-------|
| **Truy xuất user** | Tìm user trong database dựa trên username |
| **Trả về UserDetails** | Cung cấp thông tin: username, password đã mã hóa, danh sách roles |
| **Tích hợp nguồn dữ liệu** | Kết nối với JPA Repository, JDBC, hoặc bất kỳ datasource nào |

### Vai trò trong kiến trúc Spring Security
```
Client Request → AuthenticationFilter → AuthenticationManager 
                                                ↓
                                       UserDetailsService (truy xuất user từ DB)
                                                ↓
                                       PasswordEncoder (xác minh password)
                                                ↓
                                       AuthenticationProvider → Security Context
```

### Tại sao cần UserDetailsService thay vì cấu hình cứng?

| Cấu hình cứng (In-memory) | UserDetailsService + Database |
|---------------------------|-------------------------------|
| User lưu trong code hoặc application.properties | User lưu trong database |
| Phải restart app khi thêm/sửa/xóa user | Thêm/sửa/xóa user real-time không cần restart |
| Không linh hoạt, không mở rộng được | Dễ dàng mở rộng, quản lý hàng nghìn user |
| Không thể lưu thông tin bổ sung (email, phone) | Có thể mở rộng entity lưu thêm thông tin |

---

## 2. Vai trò và chức năng của PasswordEncoder

### Định nghĩa
`PasswordEncoder` là interface chịu trách nhiệm **mã hóa** và **xác minh** mật khẩu trong Spring Security.

### Hai phương thức chính

```java
public interface PasswordEncoder {
    // Mã hóa mật khẩu plain text thành chuỗi đã mã hóa
    String encode(CharSequence rawPassword);
    
    // So sánh mật khẩu nhập với mật khẩu đã mã hóa
    boolean matches(CharSequence rawPassword, String encodedPassword);
}
```

### Vai trò trong luồng xác thực

1. **Khi đăng ký user mới**: `passwordEncoder.encode(password)` → Lưu vào DB
2. **Khi đăng nhập**: `passwordEncoder.matches(inputPassword, dbPassword)` → Xác minh

### Tại sao không thể "giải mã" password?

PasswordEncoder sử dụng **hàm băm một chiều (one-way hash)**:
- Mật khẩu → Hash: Dễ dàng
- Hash → Mật khẩu: Không thể (tính toán mất hàng nghìn năm)

---

## 3. Nguy hiểm của Plain Text và NoOpPasswordEncoder

### a) Plain Text Password (Mật khẩu dạng văn bản thuần)

#### Tại sao cực kỳ nguy hiểm?

| Rủi ro | Hậu quả |
|--------|---------|
| **Database Breach** | Kẻ tấn công đọc được trực tiếp password của tất cả user |
| **Insider Threat** | DBA, developer có thể nhìn thấy password user |
| **Log Leakage** | Password có thể bị log lại trong file log, monitoring system |
| **Backup Exposure** | Backup database chứa password dạng plain text |
| **Compliance Violation** | Vi phạm GDPR, PCI-DSS, và các chuẩn bảo mật |

#### Ví dụ thực tế
```
Table: users
id | username | password          | email
---|----------|-------------------|------------------
1  | admin    | admin123          | admin@company.com  ← Bất kỳ ai có quyền DB đều thấy!
2  | john_doe | MySecretPassword! | john@gmail.com
```

### b) NoOpPasswordEncoder (Không mã hóa)

#### Định nghĩa
`NoOpPasswordEncoder` là encoder **không thực hiện bất kỳ mã hóa nào** - password lưu và so sánh nguyên văn.

```java
// NoOpPasswordEncoder - KHÔNG BAO GIỜ SỬ DỤNG TRONG PRODUCTION
@Bean
public PasswordEncoder passwordEncoder() {
    return NoOpPasswordEncoder.getInstance(); // ← NGUY HIỂM!
}
```

#### Nguy hiểm của NoOpPasswordEncoder

| Vấn đề | Giải thích |
|--------|------------|
| **Khác gì plain text?** | Về bản chất: KHÔNG khác. Về hình thức: Chỉ là wrapper |
| **Tại sao tồn tại?** | Chỉ dùng cho testing, demo - KHÔNG dùng production |
| **Tấn công nào nguy hiểm?** | Tất cả: SQL Injection, XSS, CSRF, Data Breach... |

#### Ví dụ tấn công SQL Injection với NoOpPasswordEncoder
```sql
-- Attacker inject: ' OR '1'='1
SELECT * FROM users WHERE username = '' OR '1'='1' 
-- → Trả về TẤT CẢ users với password dạng plain text!
```

---

## 4. Tại sao BCryptPasswordEncoder được khuyến nghị?

### a) BCrypt là gì?

BCrypt là thuật toán băm mật khẩu dựa trên **Blowfish cipher**, được thiết kế đặc biệt cho việc mã hóa password.

### b) Đặc điểm nổi bật của BCrypt

| Đặc điểm | Giải thích | Lợi ích |
|----------|-----------|---------|
| **Salt tự động** | Mỗi password có một salt ngẫu nhiên riêng | Chống tấn công Rainbow Table |
| **Adaptive cost factor** | Có thể điều chỉnh độ khó (strength) | Tăng độ khó theo thời gian khi CPU nhanh hơn |
| **One-way hash** | Không thể giải mã ngược | Bảo vệ tuyệt đối ngay cả khi DB bị đánh cắp |
| **Widely adopted** | Được sử dụng rộng rãi, kiểm chứng bảo mật | Cộng đồng security tin tưởng |

### c) Salt là gì và tại sao quan trọng?

```
Without Salt:
admin → hash(123456) → e10adc3949ba59abbe56e057f20f883e
→ Mọi người dùng có password "123456" đều có cùng hash!
→ Attacker tạo bảng tra (Rainbow Table) để crack nhanh

With Salt:
admin → hash(123456 + "random_salt_abc") → 8d3b2c1f4a...
admin → hash(123456 + "random_salt_xyz") → 9e4c3b2a5d...
→ Cùng password nhưng hash khác nhau!
→ Rainbow Table vô dụng
```

### d) Adaptive Cost Factor (Strength)

```java
@Bean
public PasswordEncoder passwordEncoder() {
    // strength = 10 (default), có thể tăng lên 12, 14...
    return new BCryptPasswordEncoder(12); // Càng cao càng chậm, càng bảo mật
}
```

| Strength | Thời gian hash | Ứng dụng |
|----------|---------------|----------|
| 10 (default) | ~100ms | Ứng dụng thông thường |
| 12 | ~400ms | Ứng dụng yêu cầu bảo mật cao |
| 14 | ~1600ms | Banking, tài chính |

### e) Spring Boot cấu hình BCryptPasswordEncoder

```java
@Configuration
public class SecurityConfig {
    
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(); // Sử dụng BCrypt
    }
    
    @Bean
    public UserDetailsService userDetailsService(UserRepository userRepo) {
        return username -> userRepo.findByUsername(username)
            .orElseThrow(() -> new UsernameNotFoundException("User not found"));
    }
}
```

### f) So sánh các PasswordEncoder

| Encoder | Salt | Độ an toàn | Khuyến nghị |
|---------|------|-----------|-------------|
| **BCryptPasswordEncoder** | Có | Rất cao | **SỬ DỤNG** |
| **PBKDF2PasswordEncoder** | Có | Rất cao | **SỬ DỤNG** |
| **Argon2PasswordEncoder** | Có | Cao nhất | **TỐT NHẤT** (nếu có) |
| **Pbkdf2PasswordEncoder** | Có | Cao | Sử dụng được |
| **NoOpPasswordEncoder** | Không | Không có | **KHÔNG BAO GIỜ** |
| **MD5/SHA1** | Không | Dễ crack | **KHÔNG BAO GIỜ** |

---

## 5. Tổng kết

| Thành phần | Chức năng | Khuyến nghị |
|-----------|-----------|-------------|
| **UserDetailsService** | Truy xuất user từ database | Tích hợp JPA Repository |
| **PasswordEncoder** | Mã hóa và xác minh password | **BCryptPasswordEncoder** |
| **Plain Text** | Không mã hóa | **TUYỆT ĐỐI TRÁNH** |
| **NoOpPasswordEncoder** | Giả mã hóa | **KHÔNG SỬ DỤNG** |

### Quy tắc vàng bảo mật mật khẩu
1. **KHÔNG BAO GIỜ** lưu password dạng plain text
2. **LUÔN LUÔN** sử dụng BCrypt hoặc Argon2
3. **KHÔNG BAO GIỜ** sử dụng NoOpPasswordEncoder trong production
4. **LUÔN LUÔN** có salt ngẫu nhiên cho mỗi password
5. **ĐIỀU CHỈNH** cost factor phù hợp với yêu cầu bảo mật
