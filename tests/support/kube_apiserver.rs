//! Disposable loopback-only Kubernetes API server and etcd.

use std::fs::{self, File, OpenOptions};
use std::net::TcpListener;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tatarus_devpki::{DevCa, IssuedIdentity};
use tempfile::TempDir;

pub(super) struct Kube {
    _server: Process,
    _etcd: Process,
    directory: TempDir,
    port: u16,
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _killed = self.0.kill();
        let _reaped = self.0.wait();
    }
}

const NAMESPACE: &str = "/api/v1/namespaces";
const ADMISSION: &str = "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations";

impl Kube {
    pub(super) fn from_environment(
        ca: &DevCa,
        server: &IssuedIdentity,
        webhook_client: &IssuedIdentity,
        webhook_port: u16,
        publisher: &str,
    ) -> Option<Self> {
        let root = std::env::var_os("TATARUS_KUBE_FIXTURES")?;
        let root = fs::canonicalize(root).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        fs::write(path.join("ca.pem"), ca.bundle_pem()).unwrap();
        fs::write(path.join("server.pem"), server.cert_chain_pem()).unwrap();
        private(path, "server-key.pem", server.private_key_pem());
        fs::write(path.join("webhook.pem"), webhook_client.cert_chain_pem()).unwrap();
        private(path, "webhook-key.pem", webhook_client.private_key_pem());

        let token = command(Command::new("openssl").args(["rand", "-hex", "32"])).stdout;
        let token = std::str::from_utf8(&token).unwrap().trim();
        private(
            path,
            "token.csv",
            &format!("{token},{publisher},publisher,system:masters\n"),
        );
        private(
            path,
            "curl.conf",
            &format!("header = \"Authorization: Bearer {token}\"\n"),
        );
        command(Command::new("openssl").current_dir(path).args([
            "genpkey",
            "-quiet",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            "service-key.pem",
        ]));
        command(Command::new("openssl").current_dir(path).args([
            "pkey",
            "-in",
            "service-key.pem",
            "-pubout",
            "-out",
            "service-public.pem",
        ]));

        let webhook = format!("localhost:{webhook_port}");
        fs::write(
            path.join("kubeconfig.json"),
            json!({
                "apiVersion":"v1","kind":"Config",
                "users":[{"name":webhook,"user":{
                    "client-certificate":path.join("webhook.pem"),
                    "client-key":path.join("webhook-key.pem")
                }}]
            })
            .to_string(),
        )
        .unwrap();
        fs::write(path.join("admission.json"), json!({
            "apiVersion":"apiserver.config.k8s.io/v1","kind":"AdmissionConfiguration",
            "plugins":[{"name":"ValidatingAdmissionWebhook","configuration":{
                "apiVersion":"apiserver.config.k8s.io/v1","kind":"WebhookAdmissionConfiguration",
                "kubeConfigFile":path.join("kubeconfig.json")
            }}]
        }).to_string()).unwrap();

        let etcd_port = spare_port();
        let peer_port = spare_port();
        let endpoint = format!("http://127.0.0.1:{etcd_port}");
        let peer = format!("http://127.0.0.1:{peer_port}");
        let etcd = start(
            root.join("etcd").as_path(),
            path,
            "etcd.log",
            &[
                "--name=fixture",
                "--data-dir=etcd-data",
                &format!("--listen-client-urls={endpoint}"),
                &format!("--advertise-client-urls={endpoint}"),
                &format!("--listen-peer-urls={peer}"),
                &format!("--initial-advertise-peer-urls={peer}"),
                &format!("--initial-cluster=fixture={peer}"),
            ],
        );
        let port = spare_port();
        let server = start(
            root.join("kube-apiserver").as_path(),
            path,
            "apiserver.log",
            &[
                // This fixture has no cluster service endpoint to publish.
                // Kubernetes 1.37 rejects loopback for a published endpoint.
                "--endpoint-reconciler-type=none",
                "--advertise-address=127.0.0.1",
                "--bind-address=127.0.0.1",
                &format!("--secure-port={port}"),
                &format!("--etcd-servers={endpoint}"),
                "--authorization-mode=RBAC",
                "--service-cluster-ip-range=10.96.0.0/24",
                "--service-account-issuer=https://localhost",
                "--service-account-key-file=service-public.pem",
                "--service-account-signing-key-file=service-key.pem",
                "--token-auth-file=token.csv",
                "--tls-cert-file=server.pem",
                "--tls-private-key-file=server-key.pem",
                "--admission-control-config-file=admission.json",
            ],
        );
        let mut kube = Self {
            _server: server,
            _etcd: etcd,
            directory,
            port,
        };
        kube.await_ready().unwrap();
        kube.assert_status(
            NAMESPACE,
            Some(&json!({
                "apiVersion":"v1", "kind":"Namespace", "metadata":{"name":"finance"}
            })),
            201,
        );
        for name in ["alpha", "delta"] {
            kube.assert_status(
                "/api/v1/namespaces/finance/serviceaccounts",
                Some(&json!({
                    "apiVersion":"v1", "kind":"ServiceAccount", "metadata":{"name":name}
                })),
                201,
            );
        }
        Some(kube)
    }

    pub(super) fn register(&self, webhook_port: u16) {
        let ca_bundle = command(
            Command::new("openssl")
                .current_dir(self.directory.path())
                .args(["base64", "-A", "-in", "ca.pem"]),
        )
        .stdout;
        let ca_bundle = std::str::from_utf8(&ca_bundle).unwrap();
        self.assert_status(ADMISSION, Some(&json!({
            "apiVersion":"admissionregistration.k8s.io/v1", "kind":"ValidatingWebhookConfiguration",
            "metadata":{"name":"reviewed-workloads.fixture.test"},
            "webhooks":[{
                "name":"reviewed-workloads.fixture.test","admissionReviewVersions":["v1"],
                "sideEffects":"None","failurePolicy":"Fail","matchPolicy":"Exact",
                "timeoutSeconds":2,
                "namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"finance"}},
                "clientConfig":{"url":format!("https://localhost:{webhook_port}/admit/pods"),"caBundle":ca_bundle},
                "rules":[{"operations":["CREATE","UPDATE"],"apiGroups":[""],"apiVersions":["v1"],"resources":["pods","pods/ephemeralcontainers"]}]
            }]
        })), 201);
    }

    pub(super) fn call(&self, path: &str, value: Option<&Value>) -> (u16, Vec<u8>) {
        let mut curl = Command::new("curl");
        curl.current_dir(self.directory.path()).args([
            "--silent",
            "--show-error",
            "--noproxy",
            "*",
            "--max-time",
            "3",
            "--resolve",
            &format!("localhost:{}:127.0.0.1", self.port),
            "--cacert",
            "ca.pem",
            "--config",
            "curl.conf",
            "--write-out",
            "\n%{http_code}",
        ]);
        if let Some(value) = value {
            curl.args(["--json", &value.to_string()]);
        }
        let result = curl
            .arg(format!("https://localhost:{}{path}", self.port))
            .output()
            .unwrap();
        if !result.status.success() {
            return (0, result.stderr);
        }
        let Some(separator) = result.stdout.iter().rposition(|b| *b == b'\n') else {
            return (0, result.stdout);
        };
        let (body, status) = result.stdout.split_at(separator);
        let status = status.strip_prefix(b"\n").unwrap();
        let status = std::str::from_utf8(status).unwrap().parse().unwrap();
        (status, body.to_vec())
    }

    pub(super) fn assert_status(
        &self,
        path: &str,
        value: Option<&Value>,
        expected: u16,
    ) -> Vec<u8> {
        let (status, body) = self.call(path, value);
        assert_eq!(status, expected, "{}", String::from_utf8_lossy(&body));
        body
    }

    fn await_ready(&mut self) -> Result<(), String> {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(45) {
            if self._server.0.try_wait().unwrap().is_some() {
                break;
            }
            if self.call("/readyz", None).0 == 200 {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(100));
        }
        let log = fs::read_to_string(self.directory.path().join("apiserver.log")).unwrap();
        Err(format!(
            "disposable API server did not become ready: {}",
            log.lines().last().unwrap_or("")
        ))
    }
}

fn spare_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn private(directory: &Path, filename: &str, value: &str) {
    use std::io::Write;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(filename))
        .unwrap()
        .write_all(value.as_bytes())
        .unwrap();
}

fn command(command: &mut Command) -> Output {
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

fn start(program: &Path, directory: &Path, filename: &str, args: &[&str]) -> Process {
    let log = File::create(directory.join(filename)).unwrap();
    Process(
        Command::new(program)
            .current_dir(directory)
            .args(args)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap(),
    )
}
