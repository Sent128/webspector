//! Every misconfiguration this app reports, and the collector that turns hits into findings.

use crate::types::{Finding, FindingCategory, Severity};

pub struct Rule { pub id: &'static str, pub severity: Severity, pub title: &'static str, pub detail: &'static str, pub fix: &'static str }

/// One finding per rule and file. The places it was seen go into the evidence.
#[derive(Default)]
pub struct Findings(Vec<(&'static Rule, String, Vec<String>)>);

const MAX_PLACES: usize = 10;

impl Findings {
    /// `place` names a component or line. It must never contain a secret.
    pub fn add(&mut self, rule: &'static Rule, file: &str, place: impl Into<String>) {
        let place = place.into();
        match self.0.iter_mut().find(|(r, f, _)| r.id == rule.id && f == file) {
            Some((_, _, places)) => if !places.contains(&place) { places.push(place) },
            None => self.0.push((rule, file.into(), vec![place])),
        }
    }

    pub fn finish(self) -> Vec<Finding> {
        let mut findings: Vec<Finding> = self.0.into_iter().map(|(rule, file, places)| {
            let hidden = places.len().saturating_sub(MAX_PLACES);
            let mut evidence = places[..places.len() - hidden].join(", ");
            if hidden > 0 { evidence += &format!(" และอีก {hidden} จุด"); }
            Finding {
                rule: rule.id.into(),
                severity: rule.severity,
                category: FindingCategory::Config,
                title: rule.title.into(),
                detail: rule.detail.into(),
                evidence: Some(evidence),
                remediation: Some(rule.fix.into()),
                location: Some(file),
            }
        }).collect();
        findings.sort_by(|a, b| (a.severity, &a.location, &a.rule).cmp(&(b.severity, &b.location, &b.rule)));
        findings
    }
}

/// True for rules about staying up, false for rules about being attacked.
pub fn affects_uptime(rule: &str) -> bool {
    [
        &COMPOSE_NO_HEALTHCHECK, &COMPOSE_NO_RESTART, &K8S_NO_LIMITS, &K8S_NO_PROBES, &K8S_SINGLE_REPLICA, &K8S_HOST_PATH,
        &DOCKER_UNPINNED, &COMPOSE_UNPINNED, &K8S_UNPINNED,
    ].iter().any(|r| r.id == rule)
}

macro_rules! rules {
    ($($name:ident = $id:literal, $severity:ident, $title:literal, $detail:literal, $fix:literal;)*) => {
        $(pub static $name: Rule = Rule { id: $id, severity: Severity::$severity, title: $title, detail: $detail, fix: $fix };)*
        #[cfg(test)]
        pub static ALL: &[&Rule] = &[$(&$name),*];
    };
}

rules! {
    DOCKER_ROOT = "config.docker.root-user", Medium,
        "Container รันด้วย root",
        "Stage สุดท้ายไม่มี USER หรือกำหนดเป็น root ถ้าแอปถูกเจาะ ผู้โจมตีจะได้สิทธิ์ root ภายใน container",
        "เพิ่ม USER ที่ไม่ใช่ root ก่อน CMD เช่น USER node หรือสร้าง user ใหม่ด้วย adduser";
    DOCKER_UNPINNED = "config.docker.unpinned-image", Low,
        "Base image ไม่ระบุเวอร์ชัน",
        "ใช้ tag latest หรือไม่มี tag ทำให้ build แต่ละครั้งอาจได้ image คนละตัว",
        "ระบุ tag ที่ชัดเจน เช่น node:22.11-alpine หรือใช้ digest (@sha256:...)";
    DOCKER_SECRET_ENV = "config.docker.secret-in-env", High,
        "มี secret เขียนไว้ใน ENV",
        "ค่าใน ENV ติดไปกับ image ใครที่ pull image ได้ก็อ่านค่านี้ได้",
        "เปลี่ยน secret ตัวนี้ แล้วส่งค่าตอนรัน container หรือใช้ secret manager แทน";
    DOCKER_SECRET_ARG = "config.docker.secret-in-arg", Medium,
        "ส่ง secret ผ่าน ARG",
        "ค่าของ build argument ค้างอยู่ใน image history และอ่านได้ด้วย docker history",
        "ใช้ RUN --mount=type=secret แทน ARG";
    DOCKER_ADD_URL = "config.docker.add-url", Low,
        "ADD ดาวน์โหลดไฟล์จาก URL โดยไม่ตรวจ checksum",
        "ถ้าไฟล์ปลายทางถูกเปลี่ยน image จะได้ไฟล์ใหม่ไปโดยไม่มีใครรู้",
        "ใช้ ADD --checksum=sha256:... หรือดาวน์โหลดด้วย curl แล้วตรวจ checksum";

    COMPOSE_PRIVILEGED = "config.compose.privileged", High,
        "Container รันแบบ privileged",
        "privileged ให้สิทธิ์เกือบเท่า root ของเครื่อง host",
        "ลบ privileged แล้วเพิ่มเฉพาะ capability ที่ต้องใช้ผ่าน cap_add";
    COMPOSE_SOCKET = "config.compose.docker-socket", High,
        "Mount docker.sock เข้า container",
        "ใครที่คุม container นี้ได้ จะสั่ง Docker ของ host ได้ทั้งหมด แม้ mount แบบ read-only",
        "เอา mount นี้ออก หรือวาง docker-socket-proxy ที่จำกัดคำสั่งไว้ข้างหน้า";
    COMPOSE_PUBLIC_DATASTORE = "config.compose.public-datastore-port", Medium,
        "เปิด port ของ database/cache/queue ทุก network interface",
        "port ที่ไม่ระบุ IP จะเปิดบน 0.0.0.0 และ Docker ข้ามกฎของ ufw จึงอาจเข้าถึงได้จากภายนอก",
        "ลบ ports ถ้าใช้แค่ภายใน network ของ compose หรือผูกกับ 127.0.0.1 เช่น 127.0.0.1:5432:5432";
    COMPOSE_NO_HEALTHCHECK = "config.compose.no-healthcheck", Info,
        "Service ไม่มี healthcheck",
        "Docker รู้แค่ว่า process ยังรันอยู่ ไม่รู้ว่าแอปตอบได้จริงหรือไม่",
        "เพิ่ม healthcheck แล้วใช้ depends_on แบบ condition: service_healthy";
    COMPOSE_NO_RESTART = "config.compose.no-restart", Info,
        "Service ไม่มี restart policy",
        "ถ้า process ล่มหรือเครื่อง reboot container จะไม่กลับมารันเอง",
        "เพิ่ม restart: unless-stopped";
    COMPOSE_HOST_NETWORK = "config.compose.host-network", Medium,
        "Container ใช้ host network",
        "ทุก port ที่แอปเปิดจะออกบนเครื่อง host โดยตรง และ container เข้าถึง service ใน localhost ของ host ได้",
        "ใช้ bridge network แล้ว publish เฉพาะ port ที่จำเป็น";
    COMPOSE_UNPINNED = "config.compose.unpinned-image", Low,
        "Image ไม่ระบุเวอร์ชัน",
        "ใช้ tag latest หรือไม่มี tag การ pull ครั้งถัดไปอาจได้เวอร์ชันใหม่ที่ไม่เข้ากัน",
        "ระบุ tag ที่ชัดเจน เช่น redis:7.4-alpine";
    COMPOSE_SECRET = "config.compose.hardcoded-secret", Medium,
        "มี secret เขียนไว้ใน compose file",
        "ค่านี้ถูกเก็บใน Git ทุกคนที่เข้าถึง repository อ่านได้",
        "ย้ายค่าไปไว้ใน .env ที่ไม่ commit หรือใช้ secrets ของ compose แล้วเปลี่ยน secret เดิม";

    K8S_PRIVILEGED = "config.k8s.privileged", High,
        "Container รันแบบ privileged",
        "privileged ให้สิทธิ์เกือบเท่า root ของ node",
        "ลบ privileged: true แล้วเพิ่มเฉพาะ capability ที่ต้องใช้";
    K8S_ROOT = "config.k8s.run-as-root", Medium,
        "กำหนดให้ container รันด้วย root",
        "มี runAsUser: 0 ถ้าแอปถูกเจาะ ผู้โจมตีจะได้สิทธิ์ root ภายใน container",
        "ใช้ runAsNonRoot: true และ runAsUser ที่ไม่ใช่ 0";
    K8S_MAY_ROOT = "config.k8s.root-allowed", Low,
        "ไม่ได้ห้าม container รันด้วย root",
        "ไม่มี runAsNonRoot ถ้า image ไม่ได้กำหนด USER ไว้ container จะรันด้วย root",
        "เพิ่ม securityContext.runAsNonRoot: true";
    K8S_NO_LIMITS = "config.k8s.no-resource-limits", Low,
        "Container ไม่มี resource limits",
        "container ที่ใช้ memory เกินจะแย่งทรัพยากรของ pod อื่นบน node เดียวกัน",
        "กำหนด resources.requests และ resources.limits.memory";
    K8S_NO_PROBES = "config.k8s.no-probes", Low,
        "Container ไม่มี readiness และ liveness probe",
        "Kubernetes จะส่ง traffic เข้า pod ก่อนแอปพร้อม และไม่ restart เมื่อแอปค้าง",
        "เพิ่ม readinessProbe และ livenessProbe";
    K8S_SINGLE_REPLICA = "config.k8s.single-replica", Low,
        "Service ที่รับ traffic มี replica เดียว",
        "ถ้า pod หรือ node ล่ม service นี้จะหยุดให้บริการจนกว่า pod ใหม่จะพร้อม",
        "ตั้ง replicas อย่างน้อย 2 หรือใช้ HorizontalPodAutoscaler ที่ minReplicas ตั้งแต่ 2";
    K8S_UNPINNED = "config.k8s.unpinned-image", Low,
        "Image ไม่ระบุเวอร์ชัน",
        "ใช้ tag latest หรือไม่มี tag pod แต่ละตัวอาจรันคนละเวอร์ชัน และ rollback ไม่ได้",
        "ระบุ tag ที่ชัดเจนหรือ digest";
    K8S_HOST_PATH = "config.k8s.host-path", Medium,
        "Mount hostPath จาก node",
        "pod อ่านหรือเขียนไฟล์ของ node ได้โดยตรง และข้อมูลหายเมื่อ pod ย้าย node",
        "ใช้ PersistentVolumeClaim, configMap หรือ emptyDir แทน";
    K8S_HOST_NETWORK = "config.k8s.host-network", Medium,
        "Pod ใช้ host network",
        "pod เห็น network ของ node ทั้งหมดและข้าม NetworkPolicy",
        "ลบ hostNetwork: true แล้วเปิด port ผ่าน Service";
    K8S_SECRET = "config.k8s.hardcoded-secret", Medium,
        "มี secret เขียนไว้ใน manifest",
        "ค่านี้ถูกเก็บใน Git ทุกคนที่เข้าถึง repository อ่านได้ ค่าใน Secret เป็นแค่ base64 ไม่ใช่การเข้ารหัส",
        "ใช้ secretKeyRef กับ External Secrets หรือ Sealed Secrets แล้วเปลี่ยน secret เดิม";

    TF_ADMIN_PORT = "config.terraform.open-admin-port", High,
        "เปิด port สำหรับผู้ดูแลหรือ database ให้ทั้งอินเทอร์เน็ต",
        "กฎ ingress อนุญาต 0.0.0.0/0 เข้า port ที่ไม่ควรเปิดสู่ internet ดูเลข port ในหลักฐาน",
        "จำกัด CIDR ให้เหลือเฉพาะ VPN หรือ bastion หรืออ้างถึง security group ของแอปแทน";
    TF_OPEN_INGRESS = "config.terraform.open-ingress", Medium,
        "เปิด port ที่ไม่ใช่ 80/443 ให้ทั้งอินเทอร์เน็ต",
        "กฎ ingress อนุญาต 0.0.0.0/0 เข้า port ที่ไม่ใช่เว็บมาตรฐาน",
        "จำกัด CIDR หรือให้ traffic ผ่าน load balancer ที่ port 443";
    TF_PUBLIC_DB = "config.terraform.public-database", High,
        "Database เข้าถึงได้จากอินเทอร์เน็ต",
        "database มี public IP ความปลอดภัยจึงเหลือแค่รหัสผ่านกับ firewall",
        "ตั้ง publicly_accessible = false หรือใช้ private IP แล้วเชื่อมผ่าน VPC";
    TF_UNENCRYPTED = "config.terraform.unencrypted-storage", Medium,
        "Storage ไม่ได้เข้ารหัส",
        "ไม่ได้เปิด encryption at rest และค่าเริ่มต้นของ resource นี้คือไม่เข้ารหัส",
        "ตั้ง storage_encrypted = true หรือ encrypted = true (resource เดิมอาจต้องสร้างใหม่จาก snapshot)";
    TF_PUBLIC_BUCKET = "config.terraform.public-bucket", High,
        "Bucket เปิดให้คนทั่วไปเข้าถึง",
        "ACL หรือ IAM ของ bucket อนุญาตให้ทุกคนอ่านหรือเขียน object ได้",
        "ใช้ ACL แบบ private และเสิร์ฟไฟล์ผ่าน CDN ที่มี origin access control";
    TF_IAM_WILDCARD = "config.terraform.iam-wildcard", High,
        "IAM policy ให้สิทธิ์ทุกอย่าง",
        "policy อนุญาต action * บน resource * ถ้า credential หลุด ผู้โจมตีจะคุมได้ทั้ง account",
        "ระบุเฉพาะ action และ resource ที่ใช้จริง";
    TF_SECRET = "config.terraform.hardcoded-secret", High,
        "มี secret เขียนไว้ในไฟล์ Terraform",
        "ค่านี้ถูกเก็บทั้งใน Git และใน state file",
        "ใช้ variable แบบ sensitive หรืออ่านจาก secret manager แล้วเปลี่ยน secret เดิม";

    NGINX_OLD_TLS = "config.nginx.old-tls", Medium,
        "เปิดใช้ TLS เวอร์ชันเก่า",
        "ssl_protocols ยังรับรุ่นที่ต่ำกว่า TLS 1.2 ซึ่งถูกยกเลิกแล้ว (RFC 8996)",
        "ตั้ง ssl_protocols TLSv1.2 TLSv1.3;";
    NGINX_AUTOINDEX = "config.nginx.autoindex", Low,
        "เปิด directory listing",
        "autoindex on ทำให้ใครก็เห็นรายชื่อไฟล์ใน directory ที่ไม่มีหน้า index",
        "ลบ autoindex on ถ้าไม่ได้ตั้งใจให้เป็นหน้าดาวน์โหลดไฟล์";
    NGINX_VERSION = "config.nginx.server-tokens", Low,
        "nginx เปิดเผยเวอร์ชัน",
        "server_tokens on ส่งเลขเวอร์ชันของ nginx ใน header และหน้า error",
        "ตั้ง server_tokens off;";
}
