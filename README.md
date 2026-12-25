# Chameleon

[![CI](https://github.com/dungNHVhust/chameleon/actions/workflows/ci.yml/badge.svg)](https://github.com/dungNHVhust/chameleon/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dungNHVhust/chameleon)](https://github.com/dungNHVhust/chameleon/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Extension cho Burp Suite: mở nhiều trình duyệt tách biệt, mỗi cái một màu (kiểu PwnFox), và cho Burp gửi request ra ngoài với đúng TLS + HTTP/2 fingerprint của trình duyệt thật để không bị Cloudflare và các dịch vụ chống bot chặn.

Chỉ dùng cho mục tiêu bạn được phép kiểm thử.

## Cài đặt

1. Tải `chameleon.jar` ở trang [Releases](https://github.com/dungNHVhust/chameleon/releases/latest), hoặc tự build (xem [Build](#build)).
2. Burp → **Extensions → Add** → Extension type: **Java** → chọn `chameleon.jar`.
3. Mở tab **Chameleon**.

Yêu cầu: Burp 2025.x trở lên (Java 21+), có Chrome / Edge / Brave / Chromium trên máy. Không cần cài CA của Burp vào hệ thống.

## Dùng

- **Bấm một màu** ở hàng trên cùng → mở một Chrome riêng (cookie, storage riêng). Request của nó được tô đúng màu đó trong **Proxy → HTTP history**. Bấm lại màu đang chạy để mở thêm cửa sổ cùng phiên.
- **Anti-bot mode** (tab Anti-bot) bật sẵn: mọi công cụ của Burp (Proxy, Repeater, Intruder, Scanner) đi ra với fingerprint của chính trình duyệt bạn đang dùng. Nút **Test fingerprint** cho xem server thấy gì. Bỏ tích để Burp tự kết nối như bình thường.
- **New profile…** để thêm phiên; mỗi profile chọn được màu, trình duyệt, trang mở đầu, cờ khởi động riêng.
- Firefox + PwnFox vẫn dùng được: header `X-PwnFox-Color` được tô màu rồi gỡ khỏi request.

## Cách hoạt động

```
Chrome (profile N) ──► cổng riêng 127.0.0.1:181xx ──► Burp listener ──► helper ──► mục tiêu
                        (extension, đi từ 127.77.0.N)      (Java TLS)     (TLS của Chrome)
```

- **Tô màu:** mỗi profile nối tới Burp từ một địa chỉ loopback riêng (`127.77.0.N`). Extension nhận ra profile qua địa chỉ nguồn, nên không chèn header hay extension nào vào trình duyệt.
- **Chụp fingerprint:** trên đường đi, extension sao lại gói TLS ClientHello mà Chrome gửi cho Burp.
- **Phát lại:** `chameleon-helper` (Go, nhúng sẵn trong JAR) được đặt làm upstream proxy của Burp. Nó mở kết nối tới mục tiêu bằng đúng ClientHello vừa chụp (uTLS) và HTTP/2 kiểu Chrome (SETTINGS, WINDOW_UPDATE, thứ tự pseudo-header, priority, thứ tự header giữ nguyên). Chọn danh tính theo `User-Agent`, nên Repeater/Intruder gửi lại request của trình duyệt nào thì mang fingerprint của trình duyệt đó.
- Vì chụp từ trình duyệt thật nên Chrome lên phiên bản mới thì fingerprint tự theo, không phải chờ cập nhật preset.
- Burp sửa hai chỗ trong request của Chrome: đẩy `Cookie` lên ngay sau `Host` và bỏ `zstd` khỏi `Accept-Encoding`. Helper trả cả hai về đúng như Chrome gửi, và tự giải nén response `zstd` trước khi đưa lại cho Burp. Chạy helper với `-raw-headers` để tắt.

Khi bật Anti-bot, extension thêm một dòng vào **Settings → Network → Connections → Upstream proxy servers** của project (user `chameleon`) và tự gỡ khi tắt hoặc unload.

## Lưu ý

- **Mạng có gateway giải mã TLS** (proxy công ty, một số antivirus): gateway tự tạo lại kết nối TLS ra internet, nên mục tiêu thấy fingerprint của gateway chứ không phải của Chrome, dù helper gửi gì. Muốn mục tiêu thấy đúng fingerprint của Chrome thì helper phải đi ra bằng đường không bị giải mã: điền proxy/VPN kiểm thử vào **Outgoing proxy**, hoặc chạy helper ở máy khác (file `chameleon-helper-<hệ điều hành>-<kiến trúc>` ở trang Releases) rồi điền vào **External helper**:

  ```
  ./chameleon-helper-linux-amd64 -listen 127.0.0.1:18899 -token <chuỗi-bí-mật>
  ```

- **Khi cần HTTP/2 gốc của Burp** (request smuggling, single-packet attack, header lỗi cố ý): helper nói HTTP/1.1 với Burp rồi tự dựng lại HTTP/2, nên các kỹ thuật này không đi xuyên qua được. Giới hạn ô **Hosts** để host đó không qua helper, hoặc tắt Anti-bot.
- Burp sẽ thấy response là HTTP/1.1 và chứng chỉ server là của helper (helper không kiểm tra chứng chỉ mục tiêu, giống mặc định của Burp). Nếu bạn bật kiểm tra chứng chỉ upstream trong Burp thì phải tắt cho các host này.
- **Widget challenge của Cloudflare không đi qua Burp.** `challenges.cloudflare.com` (khung Turnstile) được Forwarder nối thẳng ra internet, nên không có trong Proxy history; trang của mục tiêu vẫn qua Burp như thường. Lý do: widget gửi một POST nhị phân khoảng 70 KB và chỉ đợi 5 giây, trong khi luồng proxy của Burp giữ response lại để phân tích thân request — với thân nhị phân, 16 KB đã mất khoảng 4 giây, từ 40 KB thì quá 25 giây — nên widget huỷ, thử lại rồi báo lỗi, và trang lặp mãi ở "Just a moment...". Danh sách này sửa ở Settings → *Never through Burp*. Trình duyệt tự cấu hình (kiểu PwnFox, trỏ thẳng vào cổng Burp) không được hưởng: hãy trỏ nó vào cổng forwarder của profile, hoặc thêm ngoại lệ proxy cho `challenges.cloudflare.com`.
- **POST nhị phân lớn tới chính host mục tiêu** vẫn qua Burp và vẫn bị Burp giữ lại theo kiểu trên (không liên quan tới Chameleon: đi thẳng vào cổng Burp cũng vậy). Đo nhanh: `head -c 16000 /dev/urandom | curl -sk -x http://127.0.0.1:8080 --data-binary @- -o /dev/null -w '%{time_total}s\n' https://example.com/` — bình thường dưới 1 giây. Nếu chậm, thử tạm dừng các task *Live audit from Proxy* ở Dashboard rồi đo lại.
- Traffic nền của Chrome (cập nhật, Safe Browsing…) mặc định đi thẳng, không vào Burp. Đổi ở Settings → *Browser's own traffic*.
- Chrome hiện thanh "unsupported command-line flag" vì cờ tin CA của Burp; extension ẩn nó bằng `--test-type`. Tắt được trong Settings.
- macOS: mỗi địa chỉ `127.77.0.N` cần được thêm một lần: `sudo ifconfig lo0 alias 127.77.0.1` (Windows và Linux không cần).
- CloakBrowser: nếu đã cài (`~/.cloakbrowser`), nó xuất hiện trong danh sách trình duyệt và được truyền `--fingerprint=<seed>` riêng cho từng profile. Cần license key của bạn.

## Gỡ lỗi

Mọi dòng ở tab **Log** cũng được ghi vào `~/.chameleon/chameleon.log` (Windows: `C:\Users\<bạn>\.chameleon\chameleon.log`). Những dòng cần có khi mọi thứ chạy đúng:

```
Anti-bot mode on: Burp reaches * through the helper at 127.0.0.1:18099 (link checked).
Blue: first request arrived from 127.77.0.1, highlighted blue
Blue: mirroring this browser's TLS fingerprint (JA4 t13d1517h2_…)
Blue: challenges.cloudflare.com connects straight to the internet, not through Burp (Settings, "Never through Burp").
```

Trang Cloudflare cứ lặp "Just a moment...": kiểm tra dòng cuối ở trên có xuất hiện không. Nếu không, trình duyệt đang không đi qua forwarder của profile, hoặc danh sách *Never through Burp* đã bị xoá trống.

## Build

```
./build.sh        # cần Go 1.23+ (tự tải toolchain 1.27), JDK 21+, Maven
```

Kết quả: `target/chameleon.jar`, đã nhúng sẵn helper cho Windows, Linux và macOS (amd64 và arm64).

| Thư mục | Nội dung |
| --- | --- |
| `src/main/java/chameleon/` | Extension (Java, Montoya API) |
| `helper/` | `chameleon-helper` (Go) |
| `src/main/resources/helper/` | Helper đã biên dịch, do `build.sh` sinh ra, không nằm trong git |

Chạy test của helper: `cd helper && go test ./...`

Phát hành bản mới: sửa số phiên bản ở `build.sh`, `pom.xml`, `helper/main.go` và `Helper.java`, rồi đẩy tag `vX.Y.Z`. GitHub Actions sẽ build và đăng `chameleon.jar` cùng các helper lên trang Releases.

## Thư viện sử dụng

- [bogdanfinn/utls](https://github.com/bogdanfinn/utls) và [bogdanfinn/fhttp](https://github.com/bogdanfinn/fhttp): phát lại TLS ClientHello và HTTP/2 kiểu trình duyệt.
- [andybalholm/brotli](https://github.com/andybalholm/brotli), [klauspost/compress](https://github.com/klauspost/compress): giải nén response.
- [Gson](https://github.com/google/gson), [Burp Montoya API](https://github.com/PortSwigger/burp-extensions-montoya-api).
- Ý tưởng tô màu theo phiên lấy từ [PwnFox](https://github.com/yeswehack/PwnFox).

## Giấy phép

[MIT](LICENSE). Chỉ dùng cho mục tiêu bạn được phép kiểm thử.
