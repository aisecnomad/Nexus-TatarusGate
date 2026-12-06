"""Render the baseline pods in the isolated test namespace."""

import argparse
import ipaddress
import json


NAMESPACE = "tatarus-baseline"
PYTHON_IMAGE = (
    "docker.io/library/python:3.12.12-alpine3.23"
    "@sha256:2d91681153dd4b8cdb52d4fd34a17b9edbafa4dd3086143cfd4b6c3a84c1acb0"
)
GATEWAY_IMAGE = "local/tatarusgate-upstream:v1.8.1"
COLLECTOR_IMAGE = "local/tatarusgate-collector:v0.166.0"


def config_map(name, filename, content):
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": name, "namespace": NAMESPACE},
        "immutable": True,
        "data": {filename: content},
    }


def pod(name, worker, container, config, mount, port=None):
    container.update({
        "name": name,
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
            "readOnlyRootFilesystem": True,
        },
        "resources": {"requests": {"cpu": "50m", "memory": "32Mi"}, "limits": {"memory": "256Mi"}},
        "volumeMounts": [{"name": "configuration", "mountPath": mount, "readOnly": True}],
    })
    if port is not None:
        container["ports"] = [{"containerPort": port}]
        container["readinessProbe"] = {
            "tcpSocket": {"port": port}, "periodSeconds": 1, "timeoutSeconds": 1,
        }

    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": NAMESPACE,
            "labels": {"tatarusgate.io/baseline-role": name},
        },
        "spec": {
            "automountServiceAccountToken": False,
            "enableServiceLinks": False,
            "restartPolicy": "Never",
            "activeDeadlineSeconds": 480,
            "nodeSelector": {"tatarusgate.io/baseline-worker": worker},
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "runAsGroup": 65532,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [container],
            "volumes": [{"name": "configuration", "configMap": {"name": config}}],
        },
    }


def fixture(fixture_source):
    return [
        config_map("fixture", "fixture.py", fixture_source),
        pod(
            "backend", "backend",
            {"image": PYTHON_IMAGE, "command": ["python", "-B", "/fixture/fixture.py", "serve"]},
            "fixture", "/fixture", port=8081,
        ),
        pod(
            "client", "edge",
            {"image": PYTHON_IMAGE, "command": ["python", "-B", "-c", "from threading import Event; Event().wait()"]},
            "fixture", "/fixture",
        ),
    ]


def gateway(backend, collector_ip=None):
    settings = {
        "config": {
            "adminAddr": "127.0.0.1:0",
            "statsAddr": "127.0.0.1:0",
            "readinessAddr": "127.0.0.1:0",
        },
        "gateways": {"fixture": {"port": 8080, "bindAddress": "0.0.0.0"}},
        "routes": [{
            "name": "fixture",
            "gateways": ["fixture"],
            "policies": {"authorization": {"rules": [
                {"require": 'request.headers["x-fixture-route"] == "allow"'},
            ]}},
            "backends": [{"host": f"{backend}:8081"}],
        }],
    }
    if collector_ip is not None:
        settings["frontendPolicies"] = {"tracing": {
            "host": f"{collector_ip}:4318",
            "protocol": "http",
            "clientSampling": True,
            "randomSampling": False,
            "resources": {"service.name": "tatarusgate-upstream-fixture"},
            "attributes": {"tatarus.enforcement_mode": "'gateway'"},
        }}
    return [
        config_map("gateway", "gateway.json", json.dumps(settings)),
        pod(
            "gateway", "edge",
            {
                "image": GATEWAY_IMAGE,
                "imagePullPolicy": "Never",
                "args": ["--file", "/config/gateway.json"],
            },
            "gateway", "/config", port=8080,
        ),
    ]


def collector():
    settings = {
        "receivers": {"otlp": {"protocols": {"http": {"endpoint": "0.0.0.0:4318"}}}},
        "exporters": {"debug": {"verbosity": "detailed"}},
        "service": {"pipelines": {"traces": {"receivers": ["otlp"], "exporters": ["debug"]}}},
    }
    return [
        config_map("collector", "collector.json", json.dumps(settings)),
        pod(
            "collector", "backend",
            {
                "image": COLLECTOR_IMAGE,
                "imagePullPolicy": "Never",
                "args": ["--config=/config/collector.json"],
            },
            "collector", "/config", port=4318,
        ),
    ]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    fixtures = commands.add_parser("fixture")
    fixtures.add_argument("source", type=argparse.FileType(encoding="utf-8"))
    proxy = commands.add_parser("gateway")
    proxy.add_argument("backend", type=ipaddress.IPv4Address)
    proxy.add_argument("--collector-ip", type=ipaddress.IPv4Address)
    commands.add_parser("collector")
    args = parser.parse_args()
    if args.command == "fixture":
        with args.source as source:
            items = fixture(source.read())
    elif args.command == "gateway":
        items = gateway(args.backend, args.collector_ip)
    else:
        items = collector()
    print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
