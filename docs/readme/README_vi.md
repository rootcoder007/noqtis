# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="NOQTIS hex logo" />

<div align="center">

[![Website](https://img.shields.io/badge/website-noqtis.dev-12706b)](https://noqtis.dev/)
[![ci](https://github.com/rootcoder007/noqtis/actions/workflows/ci.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/ci.yml)
[![coverage](https://github.com/rootcoder007/noqtis/actions/workflows/cov.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/cov.yml)
[![R-CMD-check](https://github.com/rootcoder007/noqtis/actions/workflows/r.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/r.yml)
[![fuzz](https://github.com/rootcoder007/noqtis/actions/workflows/fuzz.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/fuzz.yml)
[![docs](https://github.com/rootcoder007/noqtis/actions/workflows/docs.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/docs.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16049/badge)](https://www.bestpractices.dev/projects/16049)
[![Release](https://img.shields.io/github/v/release/rootcoder007/noqtis?label=release&color=2ea44f)](https://github.com/rootcoder007/noqtis/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/noqtis?label=PyPI&color=3775a9)](https://pypi.org/project/noqtis/)
[![npm](https://img.shields.io/npm/v/noqtis?label=npm&color=cb3837)](https://www.npmjs.com/package/noqtis)
[![crates.io](https://img.shields.io/crates/v/noqtis?label=crates.io&color=f0b400)](https://crates.io/crates/noqtis)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.rootcoder007/noqtis?label=Maven%20Central&color=6f42c1)](https://central.sonatype.com/artifact/io.github.rootcoder007/noqtis)
[![Go Reference](https://pkg.go.dev/badge/github.com/rootcoder007/noqtis/bindings/go.svg)](https://pkg.go.dev/github.com/rootcoder007/noqtis/bindings/go)
[![r-universe](https://rootcoder007.r-universe.dev/badges/noqtis)](https://rootcoder007.r-universe.dev/noqtis)
[![COPR](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fcopr.fedorainfracloud.org%2Fapi_3%2Fpackage%2F%3Fownername%3Drootcoder007%26projectname%3Dnoqtis%26packagename%3Dnoqtis%26with_latest_build%3Dtrue&query=%24.builds.latest.state&label=COPR%20build&color=2ea44f)](https://copr.fedorainfracloud.org/coprs/rootcoder007/noqtis/)
[![OBS](https://build.opensuse.org/projects/home:rootcoder007/packages/noqtis/badge.svg?type=default)](https://build.opensuse.org/package/show/home:rootcoder007/noqtis)

<div align="center">

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · **Tiếng Việt** · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>Bản dịch này có thể chậm hơn README tiếng Anh; bản tiếng Anh là bản chính thức.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) niêm phong chính xác các tệp đứng sau một kết quả bằng chữ ký hậu lượng tử, để bất kỳ ai sau này cũng có thể kiểm tra, ngoại tuyến, rằng không có gì thay đổi — hoặc thấy chính xác điều gì đã thay đổi.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS trong một phút rưỡi: tạo khóa, cố định lược đồ của một bảng, niêm phong một thư mục, kiểm tra nó, sửa một tệp, phép kiểm tra thất bại, rồi một bảng không còn khớp với lược đồ của nó; sau đó là báo cáo được niêm phong cho hai người và được ký, một khóa được giữ trong kho khóa, thư được ký và một chữ ký OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Một thư mục đã niêm phong (một capsule) mang một bản kê (manifest) của mọi tệp và một chữ ký trên bản kê đó, nhờ vậy phép kiểm tra tìm ra mọi tệp đã bị thay đổi, thêm vào hay xóa đi, và cho biết khóa nào đã niêm phong nó. NOQTIS là một thư viện C11 duy nhất không có phụ thuộc, cùng một công cụ dòng lệnh. Nó cài đặt ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2 và SHA-3, trùng khớp từng byte với các vector kiểm thử của NIST, và HQC (thử nghiệm, khớp với các tệp đáp án đã biết tham chiếu của nó). Để đóng gói khóa (key encapsulation) trên các lưới đơn giản, phi cấu trúc, nó có FrodoKEM (ISO/IEC 18033-2 Amd 2, cả mười hai bộ tham số, mọi đáp án đã biết tham chiếu), cùng các dạng lai X-Wing (X25519 với ML-KEM-768) và X25519 hoặc X448 với FrodoKEM. [Hướng dẫn KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) cho biết nên chọn cái nào. Nó có binding cho Python, JavaScript, R, Rust, Go và Java.

## Những gì được tuyên bố, kiểm thử và kiểm toán

Phần mật mã trong NOQTIS là mã C riêng, viết cho dự án này. Nó không giao việc cho OpenSSL, liboqs hay bất kỳ thư viện nào khác.

Mỗi lần push đều chạy các vector ACVP của NIST và của Project Wycheproof trên từng thuật toán; số liệu nằm trên [trang bảo mật](https://noqtis.dev/security/#test-vectors), và `ctest --test-dir build` chạy cùng các bài kiểm thử đó trên máy của bạn (xem [Biên dịch](#build)). Khớp với các vector không phải là thẩm định FIPS: NOQTIS không có chứng nhận CAVP hay CMVP. Cùng hệ thống CI đó so sánh NOQTIS với OpenSSL 3.5 trên cùng đầu vào, tự chạy apt và dnf trên các kho do NOQTIS ký (Ubuntu 24.04, Debian 12, 13 và sid, và rpm của Fedora trên rpm-sequoia; kết quả nằm trong [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)), ký và xác minh commit và tag git qua `noqtis gpg`, và biên dịch các gói phát hành cho Linux lần thứ hai trên một runner mới, thất bại nếu hai bản biên dịch khác nhau dù chỉ một byte.

Hai loại chứng minh bao phủ một phần mã nguồn. [CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) chỉ ra rằng các bộ phân tích byte không đáng tin cậy (DER, base64, JSON) luôn nằm trong giới hạn và không bao giờ tràn, với mọi đầu vào có kích thước tối đa đã nêu. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) chứng minh phần số học mà mã C dựa vào: các phép rút gọn, làm tròn, NTT và các phép mã hóa. Không cái nào là chứng minh cho toàn bộ chương trình C, và mỗi README nói rõ các chứng minh của nó dừng ở đâu.

Chưa có ai bên ngoài dự án kiểm toán mã nguồn. [docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) đặt ra phạm vi đầu tiên, có giới hạn, cho một cuộc kiểm toán độc lập: phân tích tệp khóa và bản ghi đã niêm phong, định danh thuật toán và đầu vào sai định dạng, với một phương pháp được công bố và một ví dụ tái hiện cho mỗi phát hiện.

Để báo cáo riêng tư một lỗ hổng, xem [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Các biện pháp bảo vệ

Những gì NOQTIS làm theo mặc định mà OpenSSL 4.1.1, wolfSSL 5.9.4 và liboqs 0.16.0 không làm, mỗi điểm đều được đối chiếu với mã nguồn của chúng ([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) có toàn bộ bảng và nguồn gốc của từng ô; chưa ai bên ngoài dự án rà soát nó):

| Theo mặc định | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| Giải đóng gói ML-KEM và ký ML-DSA được che (masking bậc một) | có | không | không | không |
| Mọi chữ ký được xác minh trước khi trả về (kiểm tra lỗi) | có | không | tùy chọn, một phần | không |
| Kiểm tra thời gian hằng (valgrind) và dudect trong CI | mỗi lần push | valgrind hằng ngày | không tìm thấy | valgrind hằng tuần |
| KEM và chữ ký lai và theo hồ sơ ba phần | có | KEM lai cho TLS | KEM lai cho TLS | không |

Các biện pháp bảo vệ tốn thời gian: trên một máy x86-64, trước khi có kỹ thuật che nhanh hơn và mã vector của 0.3.0, giải đóng gói ML-KEM-768 có che chạy chậm hơn khoảng 18 lần so với không che, và ký ML-DSA-44 có che và có kiểm tra chậm hơn khoảng 10 lần so với không có cả hai. [docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) giải thích vì sao, điều gì đã thay đổi từ đó, và cách lấy bảng so sánh với các thư viện khác, còn `noqtis speed` đo noqtis trên máy của bạn. Mã ML-KEM và ML-DSA mà liboqs phân phối có các chứng minh được máy kiểm tra (CBMC trên toàn bộ mã C của nó, HOL Light cho mã assembly của nó) mà NOQTIS không có.

## Độ ổn định của API và ABI

0.3.0 là bản phát hành đầu tiên có giao diện C được thiết kế để tồn tại lâu dài. Từ bản này trở đi, các hàm, kiểu và hằng của `include/noqtis.h` và `include/nqd.h` giữ nguyên ý nghĩa, và thư viện dùng chung giữ soname `libnoqtis.so.0` và phiên bản ký hiệu `NOQTIS_0`. Một chương trình biên dịch với 0.3.0 chạy được với mọi bản 0.x về sau: các bản về sau bổ sung vào giao diện và không xóa hay thay đổi những gì đã có. CI so sánh ABI của mỗi bản biên dịch với bản phát hành gần nhất (abidiff của libabigail, `packaging/abi.sh`) và thất bại khi có thay đổi không tương thích. Các tệp mà 0.3.0 ghi ra (capsule, tệp khóa, chữ ký) vẫn đọc được bởi các bản về sau.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Bảo đảm an ninh

- Mọi tệp mà con dấu liệt kê đều có trong thư mục, đúng từng byte: cùng kích thước, cùng SHA-256 và cùng SHA3-256 (muốn sửa một tệp mà không đổi cả hai giá trị băm thì cần một va chạm trong cả SHA-256 lẫn SHA3-256).
- Không có tệp nào bị thêm, xóa hay đổi tên, và không có liên kết hay tệp đặc biệt nào bị lén chèn vào.
- Bản thân danh sách chính xác là những gì người giữ khóa bí mật đã ký, bằng một chữ ký (ML-DSA hoặc SLH-DSA) được thiết kế để chống lại các cuộc tấn công bằng máy tính lượng tử, vốn sẽ phá vỡ chữ ký RSA và chữ ký đường cong elliptic.
- Với `-p key.pub`, chính khóa đó đã niêm phong nó; không có `-p`, chỉ biết rằng *một ai đó* đã niêm phong (bất kỳ ai cũng có thể tạo một capsule vượt qua phép kiểm tra khi không có `-p`), và báo cáo nói rõ điều đó.
- Bất cứ điều gì NOQTIS không thể kiểm tra đều là một phép kiểm tra thất bại, không bao giờ là một lần qua lặng lẽ.

Nó **không** chứng minh rằng một kết quả là đúng, thời điểm nó được niêm phong (trừ khi có dấu thời gian), hay ai sở hữu một khóa: xem [một phép kiểm tra chứng minh điều gì](https://noqtis.dev/guides/others/) và [mô hình mối đe dọa](https://noqtis.dev/security/).

## Nguyên tắc thiết kế

- **Bằng chứng tồn tại lâu hơn chứng chỉ của nó**: `noqtis ers` giữ một bản ghi bằng chứng (evidence record) theo RFC 4998 bên cạnh con dấu, được gia hạn trước khi chứng chỉ của một cơ quan cấp dấu thời gian hết hạn hoặc một hàm băm suy yếu, để thời điểm một thư mục được niêm phong vẫn chứng minh được trong nhiều thập kỷ.
- **Che bậc một**: ký ML-DSA, giải đóng gói ML-KEM và HQC (của FrodoKEM là thời gian hằng, không được che), hàm băm có khóa bí mật của SLH-DSA và ký Ed25519 hoạt động trên hai phần ngẫu nhiên của khóa, được kiểm tra bằng một phân tích công suất bậc một mô phỏng (TVLA) trong CI; chưa có phép đo nào trên phần cứng.
- **Chữ ký được kiểm tra trước khi phát hành**: với tệp khóa phiên bản 2 (`noqtis keygen` và `noqtis passwd` ghi định dạng này từ 0.3.0), một lỗi đơn lẻ ở bất kỳ byte lưu trữ nào của khóa ký, hoặc một bước kiểm tra bị bỏ qua khi đang ký, đều dẫn đến NQEFLT và không chữ ký nào được phát hành. Nằm ngoài phép kiểm tra này là hai lỗi phối hợp, khóa trên token, khóa KEM và khóa phiên bản 1, mà các trường chỉ chứa giá trị ngẫu nhiên của chúng vẫn có thể cho ra một chữ ký hợp lệ.
- **Tự kiểm tra**: `noqtis selftest` (và `nqselftest()` trong mọi binding) chạy các đáp án đã biết cho mọi họ thuật toán (SLH-DSA chỉ qua bước sinh khóa; `nqselftest(3)` liệt kê các bài kiểm tra) trong khoảng một phần mười giây.
- **HTTPS không cần gì khác**: `noqtis get` và `nqhreq` (trong mọi binding trừ JavaScript) tải qua TLS 1.3, hoặc TLS 1.2 với máy chủ không hỗ trợ nó, bằng client TLS riêng của thư viện và các neo tin cậy của hệ thống (trên macOS là thiết lập tin cậy của Keychain): không OpenSSL, không libcurl, một thời hạn chung cho cả yêu cầu, một proxy http:// khi được yêu cầu ([những gì nó kiểm tra](https://noqtis.dev/security/)).
- **Mã hóa và hàm băm cho các giao thức khác**: AES-SIV (RFC 5297) và AES-GCM-SIV (RFC 8452), vẫn an toàn khi một nonce bị lặp lại, mã dòng ChaCha20 (RFC 8439, không xác thực) và KangarooTwelve (RFC 9861), mỗi cái đều có trong mọi binding và được kiểm tra theo RFC của nó.
- **Mã vector được chọn lúc chạy**: trên x86-64, các nhánh AVX2 (biến đổi ML-KEM và ML-DSA, Keccak, SHA-256, FrodoKEM, phần che) và các phần mở rộng SHA có trong mọi bản biên dịch và được dùng khi bộ xử lý hỗ trợ; trên arm64 là các lệnh SHA-256. Chúng cho ra cùng các byte như mã C khả chuyển, điều mà các bài kiểm thử kiểm tra theo cả hai chiều; `NOQTIS_NOSIMD=1` tắt chúng.
- **Nhúng**: `-DNQFREE=ON` chỉ biên dịch các thuật toán, cho firmware và nhân hệ điều hành: không hệ điều hành, tính ngẫu nhiên do bên gọi cung cấp, và không có bộ cấp phát bộ nhớ ngoại trừ cho Argon2id, vốn nhận một bộ cấp phát từ bên gọi (`nqsetal`).

## Thư điện tử, quản lý khóa và token phần cứng

Cùng các khóa đó cũng ký và mã hóa cho con người, theo các định dạng mà công cụ thư và công cụ khóa vốn đã đọc được:

- **Nhiều người nhận, và có chữ ký**: `noqtis box -p ann.pub -p bob.pub -s me` niêm phong một tệp cho nhiều người cùng lúc, được người gửi ký; bất kỳ ai trong số họ cũng mở được.
- **Một kho khóa**: `noqtis keys` giữ khóa công khai của người khác theo tên của họ, chứng thực chúng, và tìm một khóa theo địa chỉ e-mail.
- **S/MIME và CMS**: `noqtis cert` ghi chứng chỉ X.509 cho khóa noqtis, và `noqtis smime` ký và mã hóa thư bằng ML-DSA, SLH-DSA và ML-KEM.
- **OpenPGP**: `noqtis pgp` tạo khóa phiên bản 6 (RFC 9580) với các thuật toán hậu lượng tử của RFC 9980, và ký, xác minh, mã hóa và giải mã bằng chúng.
- **Kho, commit và bản phát hành có chữ ký**: `noqtis gpg` và `noqtis gpgv` nhận các dòng lệnh mà git, apt và rpm truyền cho gpg, với các khóa đó; `noqtis apt sign` và `noqtis rpm sign` ký một kho bằng hai khóa thuộc hai họ khác nhau (ML-DSA-87+Ed448 và SLH-DSA), và `noqtis apt hook install` khiến apt kiểm tra chúng ([hướng dẫn](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Khóa trên token**: `noqtis token` ký và giải đóng gói bằng các khóa nằm yên trên một token PKCS #11 (thẻ thông minh hoặc mô-đun bảo mật phần cứng), và `noqtis seal --token` niêm phong một thư mục bằng một khóa như vậy.
- **Ổ đĩa và két không có bộ đếm phần cứng để đặt lại**: `noqtis vault` giữ các thư mục trong một tệp mã hóa duy nhất mà mọi hệ thống đều mở được không cần trình điều khiển, và `noqtis luks` mở khóa các ổ LUKS2 qua một plugin token của cryptsetup. Cả hai mở bằng cụm mật khẩu qua Argon2id với 1 GiB và mọi yếu tố đã đăng ký (FIDO2 hmac-secret, một khóa PKCS #11, một tệp khóa), không bao giờ chỉ dựa vào một bộ đếm khóa, với một khóa khôi phục hậu lượng tử (`noqtis recovery`); cụm mật khẩu mới được ước lượng độ mạnh và cụm yếu bị từ chối ([hướng dẫn](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Khóa được bảo vệ bằng cụm mật khẩu**: mặc định là Argon2id, hoặc PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) khi quy định yêu cầu; `noqtis passwd` đổi cụm mật khẩu.
- **Dạng văn bản (armor)**: `sign -a` và `box -a` ghi một chữ ký hoặc một tệp đã niêm phong dưới dạng văn bản (RFC 7468), để dán vào một tin nhắn.

## Nguồn gốc dữ liệu

Một capsule cũng có thể cho biết dữ liệu của nó đến từ đâu và có dạng thế nào, trong một bản ghi dữ liệu (`noqtis.data.json`) được con dấu bao phủ như mọi tệp khác:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

Tầng dữ liệu (`nqd.h`, `-lnqd`) là một thư viện riêng dựa trên API công khai, nằm ngoài lõi; xem `noqtis-data(1)` và `noqtis-data(5)`.

`noqtis seal --env` còn ghi lại máy đã tạo ra kết quả (phiên bản hệ điều hành, các gói, thiết lập nhân, giá trị băm của các tệp được chọn) thành `noqtis.env.json`, và `noqtis check --env-diff` liệt kê máy kiểm tra khác ở những điểm nào; xem `noqtis-env(1)` và [docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

Kho này cũng là một GitHub Action (`action.yml`): nó biên dịch `noqtis` từ chính mã nguồn của mình (có bộ nhớ đệm), đưa vào `PATH`, rồi niêm phong, kiểm tra hoặc báo cáo về một thư mục capsule, hoặc kiểm tra dữ liệu của nó có bị trôi (drift) và nguồn của nó có thay đổi không, trên các runner Linux, macOS và Windows.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Mọi đầu vào và đầu ra (`ok`, `status`, `verified`, `changed`, `failed`, `report`, `json`, ...) đều có trong [hướng dẫn CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Cài đặt

Từ một gói:

```sh
brew install rootcoder007/noqtis/noqtis          # macOS and Linux
scoop bucket add noqtis https://github.com/rootcoder007/scoop-noqtis
scoop install noqtis/noqtis                      # Windows
docker pull ghcr.io/rootcoder007/noqtis          # container
pip install noqtis                               # Python
npm install noqtis                               # Node, Deno, Bun, browsers
cargo add noqtis                                 # Rust
go get github.com/rootcoder007/noqtis/bindings/go@latest   # Go (cgo)
```

```r
install.packages("noqtis", repos = c("https://rootcoder007.r-universe.dev",
                                     "https://cloud.r-project.org"))
```

Java (JDK 22 trở lên) lấy `io.github.rootcoder007:noqtis` từ Maven Central; thư viện nằm bên trong tệp jar. Mỗi bản phát hành cũng có các gói lưu trữ cho Linux, macOS và Windows, kèm `install.sh` và `install.ps1` là các tệp riêng bên cạnh: các script tải đúng gói, kiểm tra và cài đặt nó. Để cài từ một gói bạn đã có, hãy sao chép `bin/`, `include/`, `lib/` và `share/` của nó vào một tiền tố như `/usr/local`. Có các gói RPM và deb trên Fedora COPR và openSUSE Build Service.

Để cập nhật lệnh về sau, chạy `noqtis update`: nó nâng cấp bản Homebrew bằng brew, cho biết trình quản lý gói nào sở hữu bất kỳ bản đóng gói nào khác, và thay bản do script cài đặt tạo ra bằng bản phát hành mới nhất, đã được kiểm tra theo `SHA256SUMS` có chữ ký của nó. Khi không truy cập được GitHub, các tệp phát hành cũng được cung cấp tại `https://noqtis.dev/rel` (bản sao hằng ngày của bản phát hành mới nhất); `NOQTIS_BASE=https://noqtis.dev/rel` trỏ các script cài đặt tới đó.

Từ kho này:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Các công thức đóng gói cho Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void và Wolfi nằm trong `packaging/`, còn cho các bộ sưu tập khác (Nixpkgs, conda-forge, Conan, vcpkg, winget và nhiều nữa) nằm trong `packaging/community/`. AUR có gói này. [Trang cài đặt](https://noqtis.dev/start/install/) liệt kê mọi kênh cùng trạng thái của nó.

<a id="build"></a>
## Biên dịch

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` bỏ qua các bài kiểm thử; `-DNQFREE=ON` biên dịch thư viện độc lập (freestanding) chỉ gồm các thuật toán (nó cần nhiều nhất là `memcpy`, `memmove`, `memset` và `strcmp`, ở mọi mức tối ưu, điều mà CI kiểm tra bằng GCC và clang trên x86-64 và arm64; clang của Apple thêm `bzero` cho một kext macOS; hãy cung cấp cho nó một nguồn ngẫu nhiên bằng `nqsetrng` và, cho Argon2id, một bộ cấp phát bằng `nqsetal`). Bản cài đặt cung cấp công cụ `noqtis`, `libnoqtis`, `noqtis.h`, `noqtis.pc`, một gói CMake và các trang hướng dẫn (`-DNQMAN=OFF` bỏ qua chúng), cùng tầng dữ liệu `libnqd` và `nqd.h` (`-DNQDATA=OFF` bỏ qua chúng). Các dự án khác biên dịch với nó bằng `pkg-config --cflags --libs noqtis` hoặc `find_package(noqtis CONFIG)` và `target_link_libraries(... noqtis::noqtis)`.

Cùng phép niêm phong và kiểm tra đó từ C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

```c
#include <noqtis.h>
static uint8_t pk[1952], sk[4032];   /* ML-DSA-65 key sizes, see nqssize() */
nqrep *rep = NULL;
int rc = nqskg(NQMLDSA65, pk, sizeof pk, sk, sizeof sk);
if (rc == NQOK)
  rc = nqseal3("results", NQMLDSA65, sk, sizeof sk, pk, sizeof pk, NULL,
               NULL, 0, NULL, 0);   /* format 3, as noqtis seal writes */
nqwipe(sk, sizeof sk);
if (rc == NQOK)
  rc = nqchk("results", pk, sizeof pk, &rep);   /* NQOK, or NQEVRFY + report */
nqrepfree(rep);
```

## Tài liệu

- Trang web: <https://noqtis.dev/>: bắt đầu, hướng dẫn, bài hướng dẫn cho [C](https://noqtis.dev/guides/c/), [Python](https://noqtis.dev/guides/py/), [JavaScript](https://noqtis.dev/guides/js/), [R](https://noqtis.dev/guides/r/), [Rust](https://noqtis.dev/guides/rust/), [Go](https://noqtis.dev/guides/go/) và [Java](https://noqtis.dev/guides/java/), định dạng capsule, tài liệu tham chiếu API cho C, Python, JavaScript, R, Rust, Go và Java, dòng lệnh, và [vì sao cần chứng minh nguồn gốc hậu lượng tử ngay bây giờ](https://noqtis.dev/explain/why/).
- Các trang hướng dẫn, được cài cùng thư viện: `man noqtis`, `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`, `man nqsign`, `man noqtis-capsule` (mã nguồn trong [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- Đặc tả định dạng capsule: [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); định dạng bản ghi dữ liệu: [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Nên chọn cơ chế đóng gói khóa nào (lưới có cấu trúc hay phi cấu trúc, mã, dạng lai) và cách thay đổi về sau: [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Kho apt và rpm ký hậu lượng tử, cho người bảo trì và người dùng, kèm những gì mỗi phiên bản apt, rpm và dnf làm với chúng: [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Mã hóa ổ đĩa và két, mô hình mối đe dọa (evil maid, bootkit, rollback) và điểm khác biệt so với BitLocker chỉ dùng TPM: [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Ví dụ chạy được: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), được biên dịch và chạy trong CI.

## Đóng góp, bảo mật, trích dẫn

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): biên dịch, kiểm thử, phong cách commit và các quy tắc cho mã nguồn. Mọi người tuân theo [Quy tắc ứng xử](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): báo cáo riêng tư một lỗ hổng.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): cách trích dẫn NOQTIS.

## Lời cảm ơn

NOQTIS cài đặt các tiêu chuẩn đã công bố và được kiểm tra đối chiếu với công trình của người khác.

- Các thuật toán là của FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) và FIPS 205 (SLH-DSA) của NIST, vốn chuẩn hóa thiết kế của các nhóm CRYSTALS-Kyber, CRYSTALS-Dilithium và SPHINCS+; HQC, của những người đã đệ trình nó vào quy trình của NIST; FrodoKEM, của nhóm FrodoKEM, mà noqtis khớp với các đáp án đã biết của bản cài đặt tham chiếu; X-Wing, của Connolly, Schwabe và Westerbaan; SHA-2 và SHA-3 (FIPS 180-4, FIPS 202); và Ed25519 (RFC 8032; Bernstein, Duif, Lange, Schwabe và Yang).
- Các vector kiểm thử là của NIST, từ Automated Cryptographic Validation Protocol, và của Project Wycheproof.
- Các bước kiểm tra chạy trên CBMC (chứng minh có giới hạn), Lean 4 và Mathlib (chứng minh phần số học), dudect và Valgrind (thời gian), libFuzzer và ClusterFuzzLite (fuzzing) và OpenSSL 3.5 (khớp trên cùng đầu vào).
- Dấu thời gian và bản ghi bằng chứng tuân theo RFC 3161 và RFC 4998.

Cũng xin cảm ơn những người đã dành thời gian: Uwe Ligges và các đồng nghiệp tại CRAN; Jeroen Ooms, vì R-universe; Mark Padgham và Mauro Lepore, trong đợt bình duyệt của rOpenSci, những người có nhận xét và công cụ đã định hình các bước kiểm tra ở đây; cộng đồng Fedora, đặc biệt là các quản trị viên hệ thống, vì đã giúp đỡ với COPR; những người bảo trì CRAN Task Views và các bộ sưu tập gói của các bản phân phối đã trả lời và xem xét các yêu cầu; và tất cả những ai đã xem xét công trình này.

<a id="licence"></a>
## Giấy phép

Được cấp phép theo một trong hai giấy phép:

- Apache License, Version 2.0, với LLVM exception ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), hoặc
- MIT license ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) hoặc <https://opensource.org/licenses/MIT>),

tùy bạn lựa chọn (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

Lựa chọn MIT giúp noqtis dùng được ở những nơi mà riêng Apache License thì không: nhân Linux nhận mã theo các giấy phép tương thích với GPL phiên bản 2, trong đó có MIT, và không nhận mã chỉ theo Apache-2.0. Sản phẩm đóng, các nhân khác và trình điều khiển có thể dùng một trong hai giấy phép. Bản biên dịch cho nhân (`-DNQKERN=ON`) giữ mỗi khung ngăn xếp trong phạm vi 1 KiB và lấy bộ nhớ làm việc từ bộ cấp phát của bên gọi; [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) có một mô-đun Linux, một thư viện cho trình điều khiển Windows và một kext macOS được xây dựng trên nó. Mô-đun Linux đăng ký các chữ ký của nó (ML-DSA, SLH-DSA, Ed25519) và X25519/X448 với API mật mã của nhân.

Trừ khi bạn tuyên bố rõ ràng khác đi, mọi đóng góp mà bạn cố ý gửi để đưa vào tác phẩm, như được định nghĩa trong giấy phép Apache-2.0, sẽ được cấp phép kép như trên, không kèm bất kỳ điều khoản hay điều kiện bổ sung nào.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
