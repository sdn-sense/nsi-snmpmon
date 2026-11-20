# NSI SNMPMonitor

SENSE documentation: [https://sdn-sense.dev](https://sdn-sense.dev/).

This is a simple SNMP monitor that uses the Python3 SNMP library to monitor a device and expose SNMP Metrics in Prometheus format. It also runs a simple web server to expose the metrics over plain HTTP (no TLS, no client certificate authentication). It is meant to run as a private service: restrict access at the network level (e.g. a Kubernetes NetworkPolicy allowing only Prometheus/RTMon) and do not expose it publicly.

## How to run

In case of Docker, you can run the following command to start the SNMPMonitor:

```bash
cd examples/docker/
# 1. Please make sure to update the SNMPMonitor configuration inside conf/snmp-mon.yaml
# 2. Run the following command to start the SNMPMonitor
./run.sh -i latest
```

In case of Kubernetes, you can run the following command to start the SNMPMonitor:

```bash
cd examples/kubernetes/
# 1. Please make sure to update the SNMPMonitor configuration inside the kube-template.yaml file.
# 2. Please make sure you change namespace to your desired namespace.
# 3. Run the following command to start the SNMPMonitor
kubectl apply -f kube-template.yaml
```
