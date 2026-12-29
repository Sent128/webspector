import type { AppError } from "../types/generated/AppError";
import type { Route } from "./nav";

export interface NextStep {
  title: string;
  hint: string;
  link: { label: string; route: Route } | null;
}

export const nextStep: Record<AppError["kind"], NextStep> = {
  invalid: { title: "ข้อมูลที่กรอกใช้ไม่ได้", hint: "แก้ตามรายละเอียดด้านล่าง แล้วลองอีกครั้ง", link: null },
  offlineBlocked: {
    title: "โหมดออฟไลน์บล็อกการเชื่อมต่อนี้",
    hint: "ยังไม่มีข้อมูลออกจากเครื่อง ถ้าต้องการเชื่อมต่อให้ปิดโหมดออฟไลน์ก่อน",
    link: { label: "ไปที่ตั้งค่าโหมดออฟไลน์", route: { page: "settings", section: "privacy" } },
  },
  circuitOpen: {
    title: "พักการยิง request ไป host นี้ชั่วคราว",
    hint: "host ตอบผิดพลาดติดกันหลายครั้ง แอปจึงหยุดเพื่อไม่เพิ่มภาระให้ production รอสักครู่แล้วลองใหม่",
    link: null,
  },
  missingSecret: {
    title: "ยังไม่ได้ใส่ key หรือ token",
    hint: "ใส่ใน Keychain ของเครื่องก่อน แล้วลองอีกครั้ง",
    link: { label: "ไปที่ Keys และ tokens", route: { page: "settings", section: "secrets" } },
  },
  unauthorized: {
    title: "ปลายทางไม่รับ key หรือ token นี้",
    hint: "token อาจหมดอายุ ถูกถอน หรือสิทธิ์ไม่พอ ตรวจสิทธิ์หรือใส่ token ใหม่",
    link: { label: "ไปที่ Keys และ tokens", route: { page: "settings", section: "secrets" } },
  },
  network: { title: "เชื่อมต่อไม่ได้", hint: "ตรวจ URL, อินเทอร์เน็ต, VPN และ firewall ถ้าใช้ Ollama ให้ดูว่าเปิดอยู่", link: null },
  upstream: { title: "ปลายทางตอบกลับมาในรูปแบบที่ใช้ไม่ได้", hint: "ลองอีกครั้ง ถ้ายังเป็นอยู่ให้ดูรายละเอียดด้านล่าง", link: null },
  storage: { title: "อ่านหรือเขียนข้อมูลในเครื่องไม่สำเร็จ", hint: "ตรวจพื้นที่ดิสก์และสิทธิ์เข้าถึงไฟล์", link: null },
  notFound: { title: "ไม่พบข้อมูลนี้", hint: "รายการอาจถูกลบหรือย้ายไปแล้ว", link: null },
};
