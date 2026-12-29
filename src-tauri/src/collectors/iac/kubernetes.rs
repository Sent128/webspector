//! Kubernetes manifests.

use std::collections::BTreeMap;

use super::graph::{Endpoint, kind_of_image};
use super::yaml::{Value, at, entries, is_true, list, text, text_at};
use super::{Report, Source, dir_of, is_literal_secret, is_unpinned, rules, yaml};
use crate::types::NodeKind;

struct Object<'a> { file: &'a str, kind: String, name: String, namespace: String, body: Value }

struct Workload<'a> { id: String, object: &'a Object<'a>, labels: BTreeMap<String, String>, receives_traffic: bool }

pub fn read<'a>(sources: impl Iterator<Item = &'a Source>, report: &mut Report) {
    let objects = parse(sources, report);
    report.graph.namespaces.extend(objects.iter().map(|o| o.namespace.clone()));
    let of = |kind: &'static str| objects.iter().filter(move |o| o.kind == kind);

    let mut workloads: Vec<Workload> = objects.iter().filter_map(|o| read_workload(o, &objects, report)).collect();

    for service in of("Service") {
        let node = report.graph.node(&service.name, NodeKind::Service, service.file);
        let id = node.id.clone();
        let kind = text_at(&service.body, "spec.type").unwrap_or_else(|| "ClusterIP".into());
        report.graph.detail(&id, format!("Kubernetes Service: {kind}"));
        if let Some(host) = text_at(&service.body, "spec.externalName") {
            report.graph.link(&id, Endpoint { host: host.to_lowercase(), scheme: Some("ExternalName".into()), guess: false }, service.file);
        }
        let selector = labels(&service.body, "spec.selector");
        if selector.is_empty() { continue; }
        for w in workloads.iter_mut().filter(|w| w.object.namespace == service.namespace && selector.iter().all(|(k, v)| w.labels.get(k) == Some(v))) {
            w.receives_traffic = true;
            report.graph.edge(&id, &w.id, None);
        }
    }

    for ingress in of("Ingress") {
        // Charts often give the Ingress, the Service and the Deployment one name.
        let taken = report.graph.get(&ingress.name.to_lowercase()).is_some();
        let name = if taken { format!("{}-ingress", ingress.name) } else { ingress.name.clone() };
        let id = report.graph.node(&name, NodeKind::Proxy, ingress.file).id.clone();
        report.graph.detail(&id, "Kubernetes Ingress");
        let backend = |b: &Value| text_at(b, "service.name").or_else(|| text_at(b, "serviceName"));
        let mut targets: Vec<String> = ["spec.defaultBackend", "spec.backend"].iter().filter_map(|p| backend(at(&ingress.body, p)?)).collect();
        for rule in list(&ingress.body, "spec.rules") {
            if let Some(host) = text_at(rule, "host") { report.graph.detail(&id, format!("host: {host}")); }
            targets.extend(list(rule, "http.paths").iter().filter_map(|p| backend(at(p, "backend")?)));
        }
        for service in targets {
            report.graph.link(&id, Endpoint { host: service.to_lowercase(), scheme: Some("http".into()), guess: true }, ingress.file);
        }
    }

    for w in &workloads { check_replicas(w, &objects, report); }

    for secret in of("Secret") {
        let mut values = entries(&secret.body, "stringData").chain(entries(&secret.body, "data"));
        if values.any(|(_, v)| text(v).is_some_and(|v| !v.is_empty() && !v.contains(['$', '<']))) {
            report.findings.add(&rules::K8S_SECRET, secret.file, format!("Secret {}", secret.name));
        }
    }
}

fn parse<'a>(sources: impl Iterator<Item = &'a Source>, report: &mut Report) -> Vec<Object<'a>> {
    let mut objects = Vec::new();
    let mut helm: BTreeMap<&str, usize> = BTreeMap::new();
    for source in sources {
        if source.text.contains("{{") {
            *helm.entry(dir_of(&source.path)).or_default() += 1;
            continue;
        }
        // `---` at the margin always separates documents, so one broken document does not hide the rest.
        for (i, document) in source.text.split("\n---").enumerate() {
            let document = if i == 0 { document.trim_start_matches("---") } else { document };
            let Some(body) = report.parsed(&source.path, yaml::parse(document)) else { continue };
            add_object(&source.path, body, &mut objects);
        }
    }
    for (dir, count) in helm {
        report.warnings.push(tr!("{dir}: skipped {count} Helm template files (run helm template and open the result instead)", dir, count));
    }
    objects
}

fn add_object<'a>(file: &'a str, body: Value, objects: &mut Vec<Object<'a>>) {
    let kind = text_at(&body, "kind").unwrap_or_default();
    if kind == "List" { return list(&body, "items").iter().for_each(|item| add_object(file, item.clone(), objects)); }
    let Some(name) = text_at(&body, "metadata.name") else { return };
    let namespace = text_at(&body, "metadata.namespace").unwrap_or_else(|| "default".into());
    objects.push(Object { file, kind, name, namespace, body });
}

fn read_workload<'a>(object: &'a Object<'a>, all: &[Object], report: &mut Report) -> Option<Workload<'a>> {
    let template = match object.kind.as_str() {
        "Deployment" | "StatefulSet" | "DaemonSet" | "Job" => at(&object.body, "spec.template")?,
        "CronJob" => at(&object.body, "spec.jobTemplate.spec.template")?,
        "Pod" => &object.body,
        _ => return None,
    };
    let pod = at(template, "spec")?;
    let containers = list(pod, "containers");
    // A Kustomize patch names a container without its image. The base has the real definition.
    let main = containers.iter().find_map(|c| text_at(c, "image"))?;

    let file = object.file;
    let node = report.graph.node(&object.name, kind_of_image(&main), file);
    let id = node.id.clone();
    if matches!(object.kind.as_str(), "Deployment" | "StatefulSet") { node.replicas = Some(replicas(object, all)); }
    report.graph.detail(&id, format!("Kubernetes {}", object.kind));

    let runs_forever = !matches!(object.kind.as_str(), "Job" | "CronJob");
    for container in containers.iter().chain(list(pod, "initContainers")) {
        let init = !containers.iter().any(|c| std::ptr::eq(c, container));
        let Some(image) = text_at(container, "image") else { continue };
        let place = format!("{}/{}", object.name, text_at(container, "name").unwrap_or_default());
        let findings = &mut report.findings;
        if !init { report.graph.detail(&id, format!("image: {image}")); }
        if is_unpinned(&image) { findings.add(&rules::K8S_UNPINNED, file, format!("{place}: {image}")); }
        if is_true(container, "securityContext.privileged") { findings.add(&rules::K8S_PRIVILEGED, file, &place); }
        // The container's own setting wins over the pod's.
        let user = ["runAsUser", "runAsNonRoot"].map(|key| {
            let path = format!("securityContext.{key}");
            text_at(container, &path).or_else(|| text_at(pod, &path))
        });
        match user {
            [Some(uid), _] if uid == "0" => findings.add(&rules::K8S_ROOT, file, &place),
            [Some(_), _] => {}
            [None, Some(non_root)] if non_root == "true" => {}
            _ => findings.add(&rules::K8S_MAY_ROOT, file, &place),
        }
        if !init {
            if at(container, "resources.limits").is_none() { findings.add(&rules::K8S_NO_LIMITS, file, &place); }
            if runs_forever && ["readinessProbe", "livenessProbe"].iter().all(|p| at(container, p).is_none()) {
                findings.add(&rules::K8S_NO_PROBES, file, &place);
            }
        }
        read_env(&id, &place, container, object, all, report);
    }

    if is_true(pod, "hostNetwork") { report.findings.add(&rules::K8S_HOST_NETWORK, file, &object.name); }
    for path in list(pod, "volumes").iter().filter_map(|v| text_at(v, "hostPath.path")) {
        report.findings.add(&rules::K8S_HOST_PATH, file, format!("{}: {path}", object.name));
    }
    let labels = labels(template, "metadata.labels");
    Some(Workload { id, object, labels, receives_traffic: false })
}

fn read_env(id: &str, place: &str, container: &Value, object: &Object, all: &[Object], report: &mut Report) {
    let config_map = |name: &str| all.iter().find(|o| o.kind == "ConfigMap" && o.name == name && o.namespace == object.namespace);
    for env in list(container, "env") {
        let Some(key) = text_at(env, "name") else { continue };
        if let Some(value) = text_at(env, "value") {
            if is_literal_secret(&key, &value) { report.findings.add(&rules::K8S_SECRET, object.file, format!("{place}: {key}")); }
            report.graph.link_env(id, &key, &value, object.file);
        } else if let Some(reference) = at(env, "valueFrom.configMapKeyRef")
            && let (Some(map), Some(entry)) = (text_at(reference, "name"), text_at(reference, "key"))
            && let Some(value) = config_map(&map).and_then(|m| text(at(&m.body, "data")?.get(entry.as_str())?))
        {
            report.graph.link_env(id, &key, &value, object.file);
        }
    }
    for map in list(container, "envFrom").iter().filter_map(|e| config_map(&text_at(e, "configMapRef.name")?)) {
        for (key, value) in entries(&map.body, "data") {
            if let Some(value) = text(value) { report.graph.link_env(id, key, &value, map.file); }
        }
    }
}

/// The count a HorizontalPodAutoscaler guarantees, or the one in the manifest.
fn replicas(object: &Object, all: &[Object]) -> u32 {
    let number = |body: &Value, path: &str| text_at(body, path).and_then(|n| n.parse().ok());
    let scaler = all.iter().find(|o| o.kind == "HorizontalPodAutoscaler" && text_at(&o.body, "spec.scaleTargetRef.name").as_ref() == Some(&object.name));
    let scaled = scaler.map(|s| number(&s.body, "spec.minReplicas").unwrap_or(1));
    scaled.or_else(|| number(&object.body, "spec.replicas")).unwrap_or(1)
}

fn check_replicas(w: &Workload, all: &[Object], report: &mut Report) {
    // A second database replica needs replication, so it is not a matter of raising a number.
    let stateless = report.graph.get(&w.id).is_some_and(|n| matches!(n.kind, NodeKind::Service | NodeKind::Proxy));
    if w.receives_traffic && stateless && w.object.kind == "Deployment" && replicas(w.object, all) <= 1 {
        report.findings.add(&rules::K8S_SINGLE_REPLICA, w.object.file, &w.object.name);
    }
}

fn labels(value: &Value, path: &str) -> BTreeMap<String, String> {
    entries(value, path).filter_map(|(k, v)| Some((k.to_owned(), text(v)?))).collect()
}
