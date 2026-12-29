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
            if hidden > 0 { evidence += &format!(" and {hidden} more"); }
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
        "Container runs as root",
        "The final stage has no USER or sets it to root. If the app is compromised, the attacker is root inside the container",
        "Add a USER other than root before CMD, such as USER node, or create one with adduser";
    DOCKER_UNPINNED = "config.docker.unpinned-image", Low,
        "Base image has no version",
        "It uses the latest tag or no tag, so each build may get a different image",
        "Give an exact tag, such as node:22.11-alpine, or a digest (@sha256:...)";
    DOCKER_SECRET_ENV = "config.docker.secret-in-env", High,
        "Secret written in ENV",
        "ENV values stay in the image. Anyone who can pull it can read them",
        "Rotate this secret, then pass it when the container starts or use a secret manager";
    DOCKER_SECRET_ARG = "config.docker.secret-in-arg", Medium,
        "Secret passed through ARG",
        "Build arguments stay in the image history, where docker history shows them",
        "Use RUN --mount=type=secret instead of ARG";
    DOCKER_ADD_URL = "config.docker.add-url", Low,
        "ADD downloads from a URL without a checksum",
        "If the file at that URL changes, the image silently gets the new one",
        "Use ADD --checksum=sha256:..., or download with curl and verify the checksum";

    COMPOSE_PRIVILEGED = "config.compose.privileged", High,
        "Container runs privileged",
        "Privileged mode grants nearly the same rights as root on the host",
        "Remove privileged and add only the capabilities you need with cap_add";
    COMPOSE_SOCKET = "config.compose.docker-socket", High,
        "docker.sock is mounted in the container",
        "Whoever controls this container controls Docker on the host, even when the mount is read-only",
        "Remove the mount, or put a docker-socket-proxy that limits commands in front of it";
    COMPOSE_PUBLIC_DATASTORE = "config.compose.public-datastore-port", Medium,
        "Database, cache or queue port open on every network interface",
        "A port without an IP binds to 0.0.0.0, and Docker bypasses ufw rules, so it may be reachable from outside",
        "Remove ports if only the compose network needs it, or bind it to 127.0.0.1, such as 127.0.0.1:5432:5432";
    COMPOSE_NO_HEALTHCHECK = "config.compose.no-healthcheck", Info,
        "Service has no healthcheck",
        "Docker only knows that the process runs, not whether the app can answer",
        "Add a healthcheck and use depends_on with condition: service_healthy";
    COMPOSE_NO_RESTART = "config.compose.no-restart", Info,
        "Service has no restart policy",
        "If the process dies or the machine reboots, the container does not come back by itself",
        "Add restart: unless-stopped";
    COMPOSE_HOST_NETWORK = "config.compose.host-network", Medium,
        "Container uses the host network",
        "Every port the app opens is exposed on the host, and the container can reach services on the host's localhost",
        "Use a bridge network and publish only the ports you need";
    COMPOSE_UNPINNED = "config.compose.unpinned-image", Low,
        "Image has no version",
        "It uses the latest tag or no tag, so the next pull may bring an incompatible version",
        "Give an exact tag, such as redis:7.4-alpine";
    COMPOSE_SECRET = "config.compose.hardcoded-secret", Medium,
        "Secret written in the compose file",
        "This value is stored in Git, where everyone with access to the repository can read it",
        "Move it to an uncommitted .env file or to compose secrets, then rotate the old secret";

    K8S_PRIVILEGED = "config.k8s.privileged", High,
        "Container runs privileged",
        "Privileged mode grants nearly the same rights as root on the node",
        "Remove privileged: true and add only the capabilities you need";
    K8S_ROOT = "config.k8s.run-as-root", Medium,
        "Container is set to run as root",
        "It has runAsUser: 0. If the app is compromised, the attacker is root inside the container",
        "Use runAsNonRoot: true and a runAsUser other than 0";
    K8S_MAY_ROOT = "config.k8s.root-allowed", Low,
        "Container may run as root",
        "There is no runAsNonRoot. If the image sets no USER, the container runs as root",
        "Add securityContext.runAsNonRoot: true";
    K8S_NO_LIMITS = "config.k8s.no-resource-limits", Low,
        "Container has no resource limits",
        "A container that uses too much memory takes resources from other pods on the same node",
        "Set resources.requests and resources.limits.memory";
    K8S_NO_PROBES = "config.k8s.no-probes", Low,
        "Container has no readiness or liveness probe",
        "Kubernetes sends traffic before the app is ready and does not restart it when it hangs",
        "Add a readinessProbe and a livenessProbe";
    K8S_SINGLE_REPLICA = "config.k8s.single-replica", Low,
        "Service with traffic has a single replica",
        "If the pod or its node fails, the service is down until a new pod is ready",
        "Set at least 2 replicas, or use a HorizontalPodAutoscaler with minReplicas of 2 or more";
    K8S_UNPINNED = "config.k8s.unpinned-image", Low,
        "Image has no version",
        "It uses the latest tag or no tag, so pods may run different versions and a rollback is impossible",
        "Give an exact tag or a digest";
    K8S_HOST_PATH = "config.k8s.host-path", Medium,
        "hostPath mounted from the node",
        "The pod can read or write files on the node directly, and the data is lost when the pod moves",
        "Use a PersistentVolumeClaim, configMap or emptyDir instead";
    K8S_HOST_NETWORK = "config.k8s.host-network", Medium,
        "Pod uses the host network",
        "The pod sees the node's whole network and bypasses NetworkPolicy",
        "Remove hostNetwork: true and expose ports through a Service";
    K8S_SECRET = "config.k8s.hardcoded-secret", Medium,
        "Secret written in the manifest",
        "This value is stored in Git, where everyone with access to the repository can read it. Values in a Secret are only base64, not encrypted",
        "Use secretKeyRef with External Secrets or Sealed Secrets, then rotate the old secret";

    TF_ADMIN_PORT = "config.terraform.open-admin-port", High,
        "Admin or database port open to the whole internet",
        "An ingress rule lets 0.0.0.0/0 reach a port that should not face the internet. The evidence shows the port",
        "Limit the CIDR to a VPN or bastion, or refer to the app's security group instead";
    TF_OPEN_INGRESS = "config.terraform.open-ingress", Medium,
        "Port other than 80 or 443 open to the whole internet",
        "An ingress rule lets 0.0.0.0/0 reach a port that is not a standard web port",
        "Limit the CIDR, or route traffic through a load balancer on port 443";
    TF_PUBLIC_DB = "config.terraform.public-database", High,
        "Database reachable from the internet",
        "The database has a public IP, so only the password and the firewall protect it",
        "Set publicly_accessible = false, or use a private IP and connect through the VPC";
    TF_UNENCRYPTED = "config.terraform.unencrypted-storage", Medium,
        "Storage is not encrypted",
        "Encryption at rest is off, and it is off by default for this resource",
        "Set storage_encrypted = true or encrypted = true (an existing resource may have to be recreated from a snapshot)";
    TF_PUBLIC_BUCKET = "config.terraform.public-bucket", High,
        "Bucket open to the public",
        "The bucket's ACL or IAM lets anyone read or write objects",
        "Use a private ACL and serve files through a CDN with origin access control";
    TF_IAM_WILDCARD = "config.terraform.iam-wildcard", High,
        "IAM policy allows everything",
        "The policy allows action * on resource *. If the credential leaks, the attacker controls the whole account",
        "List only the actions and resources in use";
    TF_SECRET = "config.terraform.hardcoded-secret", High,
        "Secret written in a Terraform file",
        "This value is stored both in Git and in the state file",
        "Use a sensitive variable or read it from a secret manager, then rotate the old secret";

    NGINX_OLD_TLS = "config.nginx.old-tls", Medium,
        "Old TLS versions enabled",
        "ssl_protocols still accepts versions below TLS 1.2, which are deprecated (RFC 8996)",
        "Set ssl_protocols TLSv1.2 TLSv1.3;";
    NGINX_AUTOINDEX = "config.nginx.autoindex", Low,
        "Directory listing enabled",
        "autoindex on lets anyone list the files in a directory without an index page",
        "Remove autoindex on unless this is meant to be a download page";
    NGINX_VERSION = "config.nginx.server-tokens", Low,
        "nginx reveals its version",
        "server_tokens on sends the nginx version in headers and on error pages",
        "Set server_tokens off;";
}
