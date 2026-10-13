
echo "Dont forget to update the snmp-mon.yaml file with the correct parameters"

docker run \
  -dit --name nsi-snmpmon \
  -v $(pwd)/../:/opt/devnsisnmpmon/:rw \
  -v $(pwd)/../config/snmp-mon.yaml:/etc/snmp-mon.yaml \
  --restart always \
  -e LISTEN_SNMPMON_PORT=8443 \
  nsi-snmpmon
