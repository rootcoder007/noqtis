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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · **ไทย** · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>คำแปลนี้อาจล้าหลัง README ภาษาอังกฤษ ฉบับภาษาอังกฤษเป็นฉบับที่ถือเป็นหลัก</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) ผนึกไฟล์ที่อยู่เบื้องหลังผลลัพธ์อย่างตรงตัวด้วยลายมือชื่อหลังควอนตัม (post-quantum) เพื่อให้ทุกคนตรวจสอบได้ในภายหลังแบบออฟไลน์ว่าไม่มีอะไรเปลี่ยนแปลง — หรือเห็นได้อย่างชัดเจนว่าอะไรเปลี่ยนไป**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS ในหนึ่งนาทีครึ่ง: สร้างกุญแจ ตรึงสคีมาของตาราง ผนึกโฟลเดอร์ ตรวจสอบ แก้ไขไฟล์หนึ่งไฟล์ การตรวจสอบล้มเหลว จากนั้นตารางที่ไม่ตรงกับสคีมาอีกต่อไป แล้วรายงานที่ผนึกถึงสองคนและลงลายมือชื่อ กุญแจที่เก็บไว้ในคลังกุญแจ อีเมลที่ลงลายมือชื่อ และลายมือชื่อ OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

โฟลเดอร์ที่ผนึกแล้ว (แคปซูล หรือ capsule) มีรายการกำกับ (manifest) ของทุกไฟล์และลายมือชื่อบนรายการนั้น การตรวจสอบจึงพบไฟล์ใดก็ตามที่ถูกแก้ไข เพิ่ม หรือลบ และแสดงว่ากุญแจใดเป็นผู้ผนึก NOQTIS คือไลบรารี C11 หนึ่งเดียวที่ไม่มีการพึ่งพาอื่น พร้อมเครื่องมือบรรทัดคำสั่ง ไลบรารีนี้ทำงาน ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2 และ SHA-3 ได้ผลตรงกับเวกเตอร์ทดสอบของ NIST ทุกไบต์ และ HQC (ทดลอง ตรงกับไฟล์คำตอบที่ทราบอ้างอิงของมัน) สำหรับการห่อหุ้มกุญแจ (key encapsulation) บนแลตทิซแบบธรรมดาที่ไม่มีโครงสร้าง มี FrodoKEM (ISO/IEC 18033-2 Amd 2 ครบทั้งสิบสองชุดพารามิเตอร์ ทุกคำตอบที่ทราบอ้างอิง) และแบบไฮบริด X-Wing (X25519 กับ ML-KEM-768) และ X25519 หรือ X448 กับ FrodoKEM [คู่มือ KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) บอกว่าควรเลือกแบบใด มี binding สำหรับ Python, JavaScript, R, Rust, Go และ Java

## สิ่งที่อ้าง ทดสอบ และตรวจสอบ (audit) แล้ว

วิทยาการเข้ารหัสใน NOQTIS เป็นโค้ด C ของตัวเองที่เขียนขึ้นสำหรับโครงการนี้ ไม่ได้ส่งงานต่อให้ OpenSSL, liboqs หรือไลบรารีอื่นใด

ทุกครั้งที่ push จะรันเวกเตอร์ ACVP ของ NIST และของ Project Wycheproof กับทุกอัลกอริทึม จำนวนอยู่ใน[หน้าความปลอดภัย](https://noqtis.dev/security/#test-vectors) และ `ctest --test-dir build` รันการทดสอบชุดเดียวกันบนเครื่องของคุณ (ดู[การบิลด์](#build)) การตรงกับเวกเตอร์ไม่ใช่การรับรอง FIPS: NOQTIS ไม่มีใบรับรอง CAVP หรือ CMVP CI ชุดเดียวกันนี้เปรียบเทียบ NOQTIS กับ OpenSSL 3.5 บนอินพุตเดียวกัน รัน apt และ dnf เองกับคลังแพ็กเกจที่ NOQTIS ลงลายมือชื่อ (Ubuntu 24.04, Debian 12, 13 และ sid และ rpm ของ Fedora บน rpm-sequoia ผลลัพธ์อยู่ใน [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)) ลงลายมือชื่อและตรวจสอบ commit และ tag ของ git ผ่าน `noqtis gpg` และบิลด์ไฟล์เผยแพร่สำหรับ Linux เป็นครั้งที่สองบน runner ใหม่ โดยจะล้มเหลวหากบิลด์ทั้งสองต่างกันแม้เพียงไบต์เดียว

การพิสูจน์สองประเภทครอบคลุมบางส่วนของโค้ด [CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) แสดงว่าตัวแยกวิเคราะห์ไบต์ที่ไม่น่าเชื่อถือ (DER, base64, JSON) อยู่ภายในขอบเขตและไม่เกิดการล้น สำหรับทุกอินพุตจนถึงขนาดที่ระบุ [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) พิสูจน์เลขคณิตที่โค้ด C พึ่งพา ได้แก่ การลดรูป การปัดเศษ NTT และการเข้ารหัส ทั้งสองไม่ใช่การพิสูจน์โปรแกรม C ทั้งหมด และ README แต่ละฉบับระบุว่าการพิสูจน์สิ้นสุดที่ใด

ยังไม่มีใครภายนอกโครงการตรวจสอบ (audit) โค้ดนี้ [docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) กำหนดขอบเขตแรกที่จำกัดไว้สำหรับการตรวจสอบโดยอิสระ ได้แก่ การแยกวิเคราะห์ไฟล์กุญแจและระเบียนที่ผนึก อัตลักษณ์ของอัลกอริทึม และอินพุตที่ผิดรูปแบบ พร้อมวิธีการที่เผยแพร่และตัวอย่างที่ทำซ้ำได้สำหรับทุกข้อค้นพบ

หากต้องการรายงานช่องโหว่แบบส่วนตัว ดู [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md)

## การป้องกัน

สิ่งที่ NOQTIS ทำโดยค่าเริ่มต้นแต่ OpenSSL 4.1.1, wolfSSL 5.9.4 และ liboqs 0.16.0 ไม่ทำ โดยแต่ละข้อได้ตรวจสอบกับซอร์สโค้ดของพวกมันแล้ว ([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) มีตารางฉบับเต็มและที่มาของแต่ละช่อง ยังไม่มีใครภายนอกโครงการทบทวนตารางนี้):

| โดยค่าเริ่มต้น | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| การถอดห่อ ML-KEM และการลงลายมือชื่อ ML-DSA แบบมาสก์ (อันดับหนึ่ง) | ใช่ | ไม่ | ไม่ | ไม่ |
| ทุกลายมือชื่อได้รับการตรวจสอบก่อนส่งคืน (ตรวจจับความผิดพลาด) | ใช่ | ไม่ | เลือกเปิดได้ บางส่วน | ไม่ |
| การตรวจสอบเวลาคงที่ (valgrind) และ dudect ใน CI | ทุกครั้งที่ push | valgrind รายวัน | ไม่พบ | valgrind รายสัปดาห์ |
| KEM และลายมือชื่อแบบไฮบริดและแบบโปรไฟล์สามส่วน | ใช่ | KEM ไฮบริดสำหรับ TLS | KEM ไฮบริดสำหรับ TLS | ไม่ |

การป้องกันมีต้นทุนด้านเวลา: บนเครื่อง x86-64 เครื่องหนึ่ง ก่อนการมาสก์ที่เร็วขึ้นและโค้ดเวกเตอร์ของ 0.3.0 การถอดห่อ ML-KEM-768 แบบมาสก์ช้ากว่าแบบไม่มาสก์ราว 18 เท่า และการลงลายมือชื่อ ML-DSA-44 แบบมาสก์และตรวจสอบช้ากว่าแบบที่ไม่มีทั้งสองอย่างราว 10 เท่า [docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) อธิบายเหตุผล สิ่งที่เปลี่ยนไปนับแต่นั้น และวิธีได้ตารางเทียบกับไลบรารีอื่น ส่วน `noqtis speed` วัดประสิทธิภาพของ noqtis บนเครื่องของคุณ โค้ด ML-KEM และ ML-DSA ที่ liboqs จัดส่งมีการพิสูจน์ที่ตรวจด้วยเครื่อง (CBMC ครอบคลุมโค้ด C ทั้งหมด และ HOL Light สำหรับแอสเซมบลี) ซึ่ง NOQTIS ไม่มี

## ความเสถียรของ API และ ABI

0.3.0 เป็นรุ่นแรกที่อินเทอร์เฟซ C ตั้งใจให้คงอยู่ยาวนาน นับจากรุ่นนี้ ฟังก์ชัน ชนิดข้อมูล และค่าคงที่ของ `include/noqtis.h` และ `include/nqd.h` คงความหมายเดิม และไลบรารีที่ใช้ร่วมกันคง soname `libnoqtis.so.0` และเวอร์ชันสัญลักษณ์ `NOQTIS_0` โปรแกรมที่บิลด์กับ 0.3.0 ทำงานได้กับทุกรุ่น 0.x ที่ออกภายหลัง: รุ่นต่อ ๆ ไปเพิ่มเติมอินเทอร์เฟซโดยไม่ลบหรือเปลี่ยนสิ่งที่มีอยู่ CI เปรียบเทียบ ABI ของทุกบิลด์กับรุ่นล่าสุด (abidiff ของ libabigail, `packaging/abi.sh`) และล้มเหลวเมื่อมีการเปลี่ยนแปลงที่ไม่เข้ากัน ไฟล์ที่ 0.3.0 เขียน (แคปซูล ไฟล์กุญแจ ลายมือชื่อ) ยังคงอ่านได้โดยรุ่นต่อ ๆ ไป

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## การรับประกันด้านความปลอดภัย

- ทุกไฟล์ที่ตราผนึกระบุไว้อยู่ในโฟลเดอร์ตรงทุกไบต์: ขนาดเท่ากัน SHA-256 เท่ากัน และ SHA3-256 เท่ากัน (การแก้ไขไฟล์โดยไม่ให้ค่าแฮชทั้งสองเปลี่ยนต้องอาศัยการชนกันทั้งใน SHA-256 และใน SHA3-256)
- ไม่มีไฟล์ใดถูกเพิ่ม ลบ หรือเปลี่ยนชื่อ และไม่มีลิงก์หรือไฟล์พิเศษใดถูกแอบใส่เข้ามา
- ตัวรายการเองตรงกับสิ่งที่ผู้ถือกุญแจลับลงลายมือชื่อไว้ทุกประการ ด้วยลายมือชื่อ (ML-DSA หรือ SLH-DSA) ที่ออกแบบให้ต้านทานการโจมตีด้วยคอมพิวเตอร์ควอนตัม ซึ่งจะทำลายลายมือชื่อ RSA และเส้นโค้งวงรีได้
- เมื่อใช้ `-p key.pub` แสดงว่ากุญแจนั้นเป็นผู้ผนึก หากไม่ใช้ `-p` บอกได้เพียงว่า*ใครสักคน*เป็นผู้ผนึก (ใครก็สร้างแคปซูลที่ผ่านการตรวจสอบโดยไม่มี `-p` ได้) และรายงานจะระบุเช่นนั้น
- สิ่งใดที่ NOQTIS ตรวจสอบไม่ได้ถือเป็นการตรวจสอบที่ล้มเหลว ไม่ใช่การผ่านแบบเงียบ ๆ

NOQTIS **ไม่ได้**พิสูจน์ว่าผลลัพธ์ถูกต้อง ผนึกเมื่อใด (เว้นแต่มีการประทับเวลา) หรือใครเป็นเจ้าของกุญแจ: ดู[สิ่งที่การตรวจสอบพิสูจน์](https://noqtis.dev/guides/others/) และ[แบบจำลองภัยคุกคาม](https://noqtis.dev/security/)

## หลักการออกแบบ

- **หลักฐานที่อยู่ได้นานกว่าใบรับรอง**: `noqtis ers` เก็บระเบียนหลักฐาน (evidence record) ตาม RFC 4998 ไว้ข้างตราผนึก และต่ออายุก่อนใบรับรองของหน่วยงานประทับเวลาหมดอายุหรือก่อนฟังก์ชันแฮชอ่อนแอลง ทำให้ยังพิสูจน์ได้ไปอีกหลายทศวรรษว่าโฟลเดอร์ถูกผนึกเมื่อใด
- **การมาสก์อันดับหนึ่ง**: การลงลายมือชื่อ ML-DSA การถอดห่อ ML-KEM และ HQC (ของ FrodoKEM เป็นแบบเวลาคงที่ ไม่ได้มาสก์) แฮชที่ใช้กุญแจลับของ SLH-DSA และการลงลายมือชื่อ Ed25519 ทำงานบนส่วนแบ่งสุ่มสองส่วนของกุญแจ ตรวจสอบด้วยการวิเคราะห์กำลังไฟฟ้าจำลองอันดับหนึ่ง (TVLA) ใน CI ยังไม่มีการวัดบนฮาร์ดแวร์
- **ตรวจลายมือชื่อก่อนปล่อยออก**: เมื่อใช้ไฟล์กุญแจรุ่น 2 (`noqtis keygen` และ `noqtis passwd` เขียนรูปแบบนี้ตั้งแต่ 0.3.0) ความผิดพลาดเพียงครั้งเดียวในไบต์ใดก็ตามที่เก็บไว้ของกุญแจลงลายมือชื่อ หรือการข้ามการตรวจสอบเพียงครั้งเดียวระหว่างลงลายมือชื่อ จะจบที่ NQEFLT และไม่มีลายมือชื่อถูกปล่อยออก นอกขอบเขตการตรวจสอบนี้ได้แก่ ความผิดพลาดสองครั้งที่ประสานกัน กุญแจบนโทเค็น กุญแจ KEM และกุญแจรุ่น 1 ซึ่งฟิลด์ที่เป็นค่าสุ่มล้วนยังอาจให้ลายมือชื่อที่ใช้ได้
- **การทดสอบตัวเอง**: `noqtis selftest` (และ `nqselftest()` ในทุก binding) รันคำตอบที่ทราบสำหรับทุกตระกูลอัลกอริทึม (SLH-DSA เฉพาะผ่านการสร้างกุญแจ `nqselftest(3)` แสดงรายการการทดสอบ) ในเวลาราวหนึ่งในสิบวินาที
- **HTTPS โดยไม่ต้องพึ่งสิ่งอื่น**: `noqtis get` และ `nqhreq` (ในทุก binding ยกเว้น JavaScript) ดึงข้อมูลผ่าน TLS 1.3 หรือ TLS 1.2 สำหรับเซิร์ฟเวอร์ที่ไม่รองรับ ด้วยไคลเอนต์ TLS ของไลบรารีเองและจุดยึดความเชื่อถือของระบบ (บน macOS คือการตั้งค่าความเชื่อถือของ Keychain): ไม่มี OpenSSL ไม่มี libcurl มีกำหนดเวลาเดียวสำหรับคำขอทั้งหมด และพร็อกซี http:// เมื่อร้องขอ ([สิ่งที่มันตรวจสอบ](https://noqtis.dev/security/))
- **รหัสลับและแฮชสำหรับโพรโทคอลอื่น**: AES-SIV (RFC 5297) และ AES-GCM-SIV (RFC 8452) ที่ยังปลอดภัยเมื่อ nonce ซ้ำ รหัสลับแบบสายธาร ChaCha20 (RFC 8439 ไม่มีการยืนยันตัวตน) และ KangarooTwelve (RFC 9861) แต่ละตัวมีในทุก binding และตรวจสอบกับ RFC ของตน
- **โค้ดเวกเตอร์ที่เลือกขณะรัน**: บน x86-64 เส้นทาง AVX2 (การแปลงของ ML-KEM และ ML-DSA, Keccak, SHA-256, FrodoKEM, การมาสก์) และส่วนขยาย SHA มีอยู่ในทุกบิลด์และถูกใช้เมื่อโปรเซสเซอร์รองรับ บน arm64 คือคำสั่ง SHA-256 ซึ่งให้ไบต์เดียวกับโค้ด C แบบพกพา การทดสอบตรวจสอบทั้งสองทาง `NOQTIS_NOSIMD=1` ปิดการใช้งาน
- **ระบบฝังตัว**: `-DNQFREE=ON` บิลด์เฉพาะอัลกอริทึม สำหรับเฟิร์มแวร์และเคอร์เนล: ไม่มีระบบปฏิบัติการ ค่าสุ่มมาจากผู้เรียก และไม่มีตัวจัดสรรหน่วยความจำ ยกเว้นสำหรับ Argon2id ซึ่งรับตัวจัดสรรจากผู้เรียก (`nqsetal`)

## อีเมล การจัดการกุญแจ และโทเค็นฮาร์ดแวร์

กุญแจชุดเดียวกันยังใช้ลงลายมือชื่อและเข้ารหัสให้ผู้คนได้ ในรูปแบบที่เครื่องมืออีเมลและเครื่องมือจัดการกุญแจอ่านได้อยู่แล้ว:

- **ผู้รับหลายคนและลงลายมือชื่อ**: `noqtis box -p ann.pub -p bob.pub -s me` ผนึกไฟล์ถึงหลายคนพร้อมกัน ลงลายมือชื่อโดยผู้ส่ง คนใดคนหนึ่งในนั้นก็เปิดได้
- **คลังกุญแจ**: `noqtis keys` เก็บกุญแจสาธารณะของผู้อื่นไว้ภายใต้ชื่อของพวกเขา รับรองกุญแจเหล่านั้น และค้นหากุญแจจากที่อยู่อีเมล
- **S/MIME และ CMS**: `noqtis cert` เขียนใบรับรอง X.509 สำหรับกุญแจ noqtis และ `noqtis smime` ลงลายมือชื่อและเข้ารหัสอีเมลด้วย ML-DSA, SLH-DSA และ ML-KEM
- **OpenPGP**: `noqtis pgp` สร้างกุญแจรุ่น 6 (RFC 9580) ด้วยอัลกอริทึมหลังควอนตัมของ RFC 9980 และใช้กุญแจเหล่านั้นลงลายมือชื่อ ตรวจสอบ เข้ารหัส และถอดรหัส
- **คลังแพ็กเกจ commit และรุ่นเผยแพร่ที่ลงลายมือชื่อ**: `noqtis gpg` และ `noqtis gpgv` รับบรรทัดคำสั่งที่ git, apt และ rpm ส่งให้ gpg โดยใช้กุญแจเหล่านั้น `noqtis apt sign` และ `noqtis rpm sign` ลงลายมือชื่อคลังแพ็กเกจด้วยกุญแจสองดอกจากต่างตระกูล (ML-DSA-87+Ed448 และ SLH-DSA) และ `noqtis apt hook install` ทำให้ apt ตรวจสอบลายมือชื่อเหล่านั้น ([คู่มือ](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md))
- **กุญแจบนโทเค็น**: `noqtis token` ลงลายมือชื่อและถอดห่อด้วยกุญแจที่อยู่บนโทเค็น PKCS #11 (สมาร์ตการ์ดหรือโมดูลความปลอดภัยฮาร์ดแวร์) และ `noqtis seal --token` ผนึกโฟลเดอร์ด้วยกุญแจดังกล่าว
- **ดิสก์และตู้นิรภัยที่ไม่มีตัวนับฮาร์ดแวร์ให้รีเซ็ต**: `noqtis vault` เก็บโฟลเดอร์ไว้ในไฟล์เข้ารหัสไฟล์เดียวที่ทุกระบบเปิดได้โดยไม่ต้องมีไดรเวอร์ และ `noqtis luks` ปลดล็อกโวลุ่ม LUKS2 ผ่านปลั๊กอินโทเค็นของ cryptsetup ทั้งสองเปิดด้วยวลีรหัสผ่านผ่าน Argon2id ที่ 1 GiB และทุกปัจจัยที่ลงทะเบียนไว้ (FIDO2 hmac-secret, กุญแจ PKCS #11, ไฟล์กุญแจ) ไม่เคยพึ่งตัวนับการล็อกเพียงอย่างเดียว พร้อมกุญแจกู้คืนหลังควอนตัม (`noqtis recovery`) วลีรหัสผ่านใหม่จะถูกประเมินความแข็งแรงและปฏิเสธวลีที่อ่อนแอ ([คู่มือ](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md))
- **กุญแจที่ป้องกันด้วยวลีรหัสผ่าน**: ค่าเริ่มต้นคือ Argon2id หรือ PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) ในกรณีที่กฎกำหนด `noqtis passwd` เปลี่ยนวลีรหัสผ่าน
- **เกราะข้อความ (armor)**: `sign -a` และ `box -a` เขียนลายมือชื่อหรือไฟล์ที่ผนึกเป็นข้อความ (RFC 7468) เพื่อวางลงในข้อความ

## แหล่งที่มาของข้อมูล

แคปซูลยังระบุได้ว่าข้อมูลมาจากที่ใดและมีรูปแบบอย่างไร ในระเบียนข้อมูล (`noqtis.data.json`) ที่ตราผนึกครอบคลุมเหมือนไฟล์อื่น ๆ:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

ชั้นข้อมูล (`nqd.h`, `-lnqd`) เป็นไลบรารีแยกที่สร้างบน API สาธารณะ อยู่นอกแกนหลัก ดู `noqtis-data(1)` และ `noqtis-data(5)`

`noqtis seal --env` ยังบันทึกเครื่องที่ใช้สร้างผลลัพธ์ (รุ่นของระบบปฏิบัติการ แพ็กเกจ การตั้งค่าเคอร์เนล ค่าแฮชของไฟล์ที่เลือก) เป็น `noqtis.env.json` และ `noqtis check --env-diff` แสดงว่าเครื่องที่ตรวจสอบแตกต่างอย่างไร ดู `noqtis-env(1)` และ [docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md)

## GitHub Action

คลังนี้ยังเป็น GitHub Action (`action.yml`): บิลด์ `noqtis` จากซอร์สของตัวเอง (มีแคช) วางไว้ใน `PATH` แล้วผนึก ตรวจสอบ หรือรายงานโฟลเดอร์แคปซูล หรือตรวจข้อมูลว่าเกิดการคลาดเคลื่อน (drift) และตรวจแหล่งที่มาว่ามีการเปลี่ยนแปลงหรือไม่ บน runner ของ Linux, macOS และ Windows

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

อินพุตและเอาต์พุตทุกตัว (`ok`, `status`, `verified`, `changed`, `failed`, `report`, `json`, ...) อยู่ใน[คู่มือ CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md)

## การติดตั้ง

จากแพ็กเกจ:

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

Java (JDK 22 ขึ้นไป) ดึง `io.github.rootcoder007:noqtis` จาก Maven Central ไลบรารีอยู่ภายใน jar ทุกรุ่นเผยแพร่ยังมีไฟล์เก็บถาวรสำหรับ Linux, macOS และ Windows โดยมี `install.sh` และ `install.ps1` เป็นไฟล์แยกอยู่ข้าง ๆ สคริปต์จะดาวน์โหลดไฟล์ที่ถูกต้อง ตรวจสอบ และติดตั้ง หากต้องการติดตั้งจากไฟล์เก็บถาวรที่มีอยู่แล้ว ให้คัดลอก `bin/`, `include/`, `lib/` และ `share/` ไปยัง prefix เช่น `/usr/local` มีแพ็กเกจ RPM และ deb บน Fedora COPR และ openSUSE Build Service

หากต้องการอัปเดตคำสั่งในภายหลัง ให้รัน `noqtis update`: คำสั่งนี้อัปเกรดสำเนาจาก Homebrew ด้วย brew บอกชื่อตัวจัดการแพ็กเกจที่เป็นเจ้าของสำเนาแบบแพ็กเกจอื่น ๆ และแทนที่สำเนาที่สคริปต์ติดตั้งสร้างไว้ด้วยรุ่นใหม่ล่าสุด ซึ่งตรวจสอบกับ `SHA256SUMS` ที่ลงลายมือชื่อแล้ว เมื่อเข้าถึง GitHub ไม่ได้ ไฟล์เผยแพร่ยังให้บริการที่ `https://noqtis.dev/rel` (สำเนารายวันของรุ่นล่าสุด) `NOQTIS_BASE=https://noqtis.dev/rel` ชี้สคริปต์ติดตั้งไปที่นั่น

จากคลังนี้:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

สูตรสำหรับ Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void และ Wolfi อยู่ใน `packaging/` และสำหรับคอลเลกชันอื่น (Nixpkgs, conda-forge, Conan, vcpkg, winget และอื่น ๆ) อยู่ใน `packaging/community/` AUR มีแพ็กเกจนี้ [หน้าการติดตั้ง](https://noqtis.dev/start/install/) แสดงทุกช่องทางพร้อมสถานะ

<a id="build"></a>
## การบิลด์

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` ข้ามการทดสอบ `-DNQFREE=ON` บิลด์ไลบรารีแบบอิสระ (freestanding) ที่มีเฉพาะอัลกอริทึม (ต้องการอย่างมากเพียง `memcpy`, `memmove`, `memset` และ `strcmp` ในทุกระดับการปรับแต่ง ซึ่ง CI ตรวจด้วย GCC และ clang บน x86-64 และ arm64 clang ของ Apple เพิ่ม `bzero` สำหรับ kext ของ macOS ให้แหล่งค่าสุ่มด้วย `nqsetrng` และสำหรับ Argon2id ให้ตัวจัดสรรด้วย `nqsetal`) การติดตั้งให้เครื่องมือ `noqtis`, `libnoqtis`, `noqtis.h`, `noqtis.pc`, แพ็กเกจ CMake และหน้าคู่มือ (`-DNQMAN=OFF` ข้ามส่วนนี้) รวมถึงชั้นข้อมูล `libnqd` และ `nqd.h` (`-DNQDATA=OFF` ข้ามส่วนนี้) โครงการอื่นบิลด์กับไลบรารีนี้ด้วย `pkg-config --cflags --libs noqtis` หรือ `find_package(noqtis CONFIG)` และ `target_link_libraries(... noqtis::noqtis)`

การผนึกและตรวจสอบแบบเดียวกันจาก C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## เอกสาร

- เว็บไซต์: <https://noqtis.dev/>: การเริ่มต้น คู่มือ บทเรียนสำหรับ [C](https://noqtis.dev/guides/c/), [Python](https://noqtis.dev/guides/py/), [JavaScript](https://noqtis.dev/guides/js/), [R](https://noqtis.dev/guides/r/), [Rust](https://noqtis.dev/guides/rust/), [Go](https://noqtis.dev/guides/go/) และ [Java](https://noqtis.dev/guides/java/) รูปแบบแคปซูล เอกสารอ้างอิง API ของ C, Python, JavaScript, R, Rust, Go และ Java บรรทัดคำสั่ง และ[ทำไมต้องเป็นการพิสูจน์แหล่งที่มาแบบหลังควอนตัมตอนนี้](https://noqtis.dev/explain/why/)
- หน้าคู่มือที่ติดตั้งมาพร้อมไลบรารี: `man noqtis`, `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`, `man nqsign`, `man noqtis-capsule` (ซอร์สอยู่ใน [man/](https://github.com/rootcoder007/noqtis/tree/main/man/))
- ข้อกำหนดรูปแบบแคปซูล: [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md) รูปแบบระเบียนข้อมูล: [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md)
- ควรเลือกการห่อหุ้มกุญแจแบบใด (แลตทิซแบบมีโครงสร้างหรือไม่มีโครงสร้าง โค้ด ไฮบริด) และจะเปลี่ยนในภายหลังอย่างไร: [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md)
- คลังแพ็กเกจ apt และ rpm ที่ลงลายมือชื่อแบบหลังควอนตัม สำหรับผู้ดูแลและผู้ใช้ พร้อมสิ่งที่ apt, rpm และ dnf แต่ละรุ่นทำกับคลังเหล่านั้น: [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)
- การเข้ารหัสดิสก์และตู้นิรภัย แบบจำลองภัยคุกคาม (evil maid, bootkit, rollback) และความแตกต่างจาก BitLocker ที่ใช้ TPM อย่างเดียว: [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)
- ตัวอย่างที่รันได้: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/) คอมไพล์และรันใน CI

## การมีส่วนร่วม ความปลอดภัย การอ้างอิง

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): การบิลด์ การทดสอบ รูปแบบ commit และกฎสำหรับโค้ด ทุกคนปฏิบัติตาม[จรรยาบรรณ](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md)
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): รายงานช่องโหว่แบบส่วนตัว
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): วิธีอ้างอิง NOQTIS

## กิตติกรรมประกาศ

NOQTIS ทำงานตามมาตรฐานที่เผยแพร่แล้ว และได้รับการตรวจสอบเทียบกับผลงานของผู้อื่น

- อัลกอริทึมเป็นของ FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) และ FIPS 205 (SLH-DSA) ของ NIST ซึ่งกำหนดมาตรฐานจากการออกแบบของทีม CRYSTALS-Kyber, CRYSTALS-Dilithium และ SPHINCS+; HQC โดยผู้เสนอในกระบวนการของ NIST; FrodoKEM โดยทีม FrodoKEM ซึ่ง noqtis ให้ผลตรงกับคำตอบที่ทราบของการใช้งานอ้างอิงของทีม; X-Wing โดย Connolly, Schwabe และ Westerbaan; SHA-2 และ SHA-3 (FIPS 180-4, FIPS 202); และ Ed25519 (RFC 8032; Bernstein, Duif, Lange, Schwabe และ Yang)
- เวกเตอร์ทดสอบเป็นของ NIST จาก Automated Cryptographic Validation Protocol และของ Project Wycheproof
- การตรวจสอบทำงานบน CBMC (การพิสูจน์แบบมีขอบเขต), Lean 4 และ Mathlib (การพิสูจน์เลขคณิต), dudect และ Valgrind (เวลา), libFuzzer และ ClusterFuzzLite (fuzzing) และ OpenSSL 3.5 (ความสอดคล้องบนอินพุตเดียวกัน)
- การประทับเวลาและระเบียนหลักฐานเป็นไปตาม RFC 3161 และ RFC 4998

ขอขอบคุณผู้ที่สละเวลาเช่นกัน: Uwe Ligges และเพื่อนร่วมงานที่ CRAN; Jeroen Ooms สำหรับ R-universe; Mark Padgham และ Mauro Lepore ในการทบทวนของ rOpenSci ซึ่งการทบทวนและเครื่องมือของพวกเขาหล่อหลอมการตรวจสอบในที่นี้; ชุมชน Fedora โดยเฉพาะผู้ดูแลระบบ สำหรับความช่วยเหลือเรื่อง COPR; ผู้ดูแล CRAN Task Views และคอลเลกชันแพ็กเกจของดิสทริบิวชันต่าง ๆ ที่ตอบและพิจารณาคำขอ; และทุกคนที่ทบทวนงานนี้

<a id="licence"></a>
## สัญญาอนุญาต

อนุญาตให้ใช้ภายใต้สัญญาอนุญาตอย่างใดอย่างหนึ่งต่อไปนี้:

- Apache License, Version 2.0 พร้อม LLVM exception ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)) หรือ
- MIT license ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) หรือ <https://opensource.org/licenses/MIT>)

ตามที่คุณเลือก (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`)

ตัวเลือก MIT ทำให้ใช้ noqtis ได้ในที่ที่ Apache License เพียงอย่างเดียวใช้ไม่ได้: เคอร์เนล Linux รับโค้ดภายใต้สัญญาอนุญาตที่เข้ากันได้กับ GPL รุ่น 2 ซึ่งรวมถึง MIT แต่ไม่รับโค้ดภายใต้ Apache-2.0 เพียงอย่างเดียว ผลิตภัณฑ์ปิด เคอร์เนลอื่น และไดรเวอร์อาจใช้สัญญาอนุญาตใดก็ได้ บิลด์สำหรับเคอร์เนล (`-DNQKERN=ON`) รักษาทุกสแตกเฟรมไว้ไม่เกิน 1 KiB และรับหน่วยความจำทำงานจากตัวจัดสรรของผู้เรียก [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) มีโมดูล Linux ไลบรารีสำหรับไดรเวอร์ Windows และ kext ของ macOS ที่สร้างบนบิลด์นี้ โมดูล Linux ลงทะเบียนลายเซ็นของตน (ML-DSA, SLH-DSA, Ed25519) และ X25519/X448 กับ crypto API ของเคอร์เนล

เว้นแต่คุณจะระบุไว้เป็นอย่างอื่นอย่างชัดแจ้ง การมีส่วนร่วมใด ๆ ที่คุณส่งโดยเจตนาเพื่อรวมไว้ในงาน ตามที่นิยามไว้ในสัญญาอนุญาต Apache-2.0 จะอยู่ภายใต้สัญญาอนุญาตคู่ตามข้างต้น โดยไม่มีข้อกำหนดหรือเงื่อนไขเพิ่มเติมใด ๆ

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
