# Webspector

แอปเดสก์ท็อปสำหรับวินิจฉัยระบบเว็บบน production ด้วย AI ทั้งสถาปัตยกรรม ต้นตอของบัค และช่องโหว่ด้านความปลอดภัย
แอปอ่านข้อมูลอย่างเดียว ไม่แก้ไฟล์ใน workspace และไม่ deploy อะไรให้ รายละเอียดข้อกำหนดอยู่ใน [spec.md](spec.md)

## เริ่มใช้งาน

ต้องมี Node.js 22 ขึ้นไป, Rust 1.94.1 ขึ้นไป และ [เครื่องมือ build ของ Tauri](https://v2.tauri.app/start/prerequisites/) ตามระบบปฏิบัติการ

```sh
npm install
npm run tauri dev      # เปิดแอปแบบพัฒนา
npm run tauri build    # สร้างไฟล์ติดตั้งใน src-tauri/target/release/bundle
```

ถ้าเจอ `cargo: command not found` ให้รัน `. "$HOME/.cargo/env"` ก่อน

ครั้งแรกให้เปิดหน้า **ตั้งค่า** แล้วเลือกโมเดล ค่าเริ่มต้นคือ Ollama ในเครื่อง ซึ่งไม่ส่งข้อมูลออกนอกเครื่อง

## ข้อมูลเดินทางอย่างไร

1. **Collectors** ดึงข้อมูลแบบอ่านอย่างเดียวจากเว็บ, Sentry, Datadog, CloudWatch, Jaeger, ไฟล์ log/OTLP และ source code ส่วน metrics มาจาก Datadog, CloudWatch และไฟล์ OTLP
2. **Sanitizer** แทนความลับและข้อมูลส่วนบุคคลด้วย placeholder เช่น `[REDACTED_EMAIL:3fa9]` ค่าเดิมค่าเดียวกันได้รหัสเดียวกันภายในการเปิดแอปแต่ละครั้ง
3. **พรีวิว** แสดงข้อความทั้งหมดที่จะส่ง พร้อมปลายทาง ปุ่มส่งจะส่งข้อความชุดที่เห็นนั้นเท่านั้น
4. **Agents** ตอบเป็น JSON ตาม schema แอปสร้าง diff เองจากไฟล์จริง จึงบอกได้ว่า patch ไหน apply ได้

LLM client รับได้เฉพาะ type `Sanitized` ซึ่งมีแต่ sanitizer ที่สร้างได้ โค้ดที่ข้ามขั้นตอนการกรองจึงคอมไพล์ไม่ผ่าน

## สิ่งที่ควรรู้ก่อนใช้

- การกรองใช้ regex, checksum และค่า entropy จึงอาจพลาดความลับที่ไม่มีรูปแบบชัดเจน ควรอ่านพรีวิวก่อนส่งไป cloud และเพิ่มกฎของทีมในหน้าตั้งค่าได้
- การสร้าง embedding ส่ง source code ที่กรองแล้วทั้ง workspace แอปจึงยอมให้ทำเฉพาะกับ Ollama ในเครื่องหรือเครือข่ายภายใน
- การตรวจ dependency ส่งชื่อ package และเวอร์ชันไปที่ OSV.dev และทำเมื่อกดปุ่มเท่านั้น
- แอปทดสอบ TLS 1.2 และ 1.3 ได้ แต่ทดสอบ TLS 1.0 และ 1.1 ไม่ได้
- token เก็บใน OS Keychain ส่วน log, ดัชนีโค้ด และผลวิเคราะห์ที่กรองแล้วเก็บใน SQLite ในเครื่อง
- ผลสแกนเว็บเก็บใน SQLite ตามที่ server ตอบมาโดยไม่กรอง แล้วค่อยกรองตอนสร้างพรีวิว ไฟล์ฐานข้อมูลจึงอาจมี URL หรือ header ที่เป็นความลับ

## โครงสร้างโค้ด

| ที่อยู่ | หน้าที่ |
| --- | --- |
| `src/` | หน้าจอ React เรียก Rust ผ่าน `src/lib/ipc.ts` ที่เดียว |
| `src/types/generated/` | type ที่สร้างจาก Rust ตอนรัน `cargo test` ห้ามแก้ด้วยมือ |
| `src-tauri/src/net.rs` | ทางออกไปยังระบบ production: rate limit, circuit breaker, โหมด offline |
| `src-tauri/src/collectors/` | ตัวเก็บข้อมูลและตัวอ่านไฟล์ config |
| `src-tauri/src/sanitizer/` | กฎการกรองความลับและ PII |
| `src-tauri/src/context/` | รวม error ที่ซ้ำ, จับคู่ stack frame กับโค้ด, ดัชนีค้นโค้ด |
| `src-tauri/src/llm/` | ตัวเชื่อม Ollama, LM Studio/vLLM, Anthropic, OpenAI, Gemini |
| `src-tauri/src/agents/` | prompt, ตัวสร้าง patch, ตัวส่งออกรายงาน |
| `src-tauri/src/storage/` | SQLite และ OS Keychain |
| `src-tauri/src/app.rs` | use case ทั้งหมดของแอป ไม่ผูกกับ Tauri จึงทดสอบได้ตรง ๆ |

## ทดสอบ

```sh
npm run typecheck && npm test
cd src-tauri && cargo test
node scripts/ui-shots.mjs /tmp/shots   # เปิดทุกหน้าใน Chrome ด้วยข้อมูลจำลอง แล้วเก็บภาพ
```

เทสต์ต่อไปนี้ใช้ของจริงภายนอก จึงไม่รันโดยอัตโนมัติ ให้รันจาก `src-tauri` หลัง `npm run build`

```sh
# เปิดหน้าต่างแอปจริงบน macOS สแกนหนึ่งเว็บ แล้วเก็บภาพ
cargo run --example window_check --features window-check -- /tmp/window https://example.com

# รัน agent ทั้งสามกับโมเดลใน Ollama ตั้ง AGENT=bug, arch หรือ security เพื่อรันทีละตัว
MODEL=gemma4 EMBED=bge-m3 cargo test --test live_ollama -- --ignored --nocapture
```
