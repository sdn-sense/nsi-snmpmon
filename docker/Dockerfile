FROM almalinux:9

MAINTAINER Justas Balcas <juztas@gmail.com>

# python3.12 rather than the EL9 default 3.9: fixed releases of urllib3, requests and friends need Python >= 3.10.
RUN dnf -y install epel-release && dnf -y update && \
    dnf -y install wget git python3.12 python3.12-devel python3.12-pip python3.12-mod_wsgi gcc net-snmp-libs net-snmp-devel openssl-devel httpd httpd-devel mod_ssl cronie fetch-crl && \
    dnf -y install https://repo.osg-htc.org/osg/25-main/osg-25-main-el9-release-latest.rpm && \
    dnf -y install osg-ca-certs && dnf clean all

# Install pip, supervisor and superlance (upgrade it)
RUN python3.12 -m pip install --no-cache-dir --upgrade setuptools pip && \
    python3.12 -m pip install --no-cache-dir supervisor superlance

RUN mkdir -p /opt/snmpmon/output/ && \
    mkdir -p /opt/httprequests/ && \
    mkdir -p /etc/grid-security/certificates && \
    mkdir -p /var/log/supervisor && \
    mkdir -p /etc/supervisord.d/ && \
    rm -f /etc/httpd/conf.d/ssl.conf && \
    chown -R apache:apache /opt/httprequests/ /opt/snmpmon/output/

RUN wget https://raw.githubusercontent.com/sdn-sense/rm-configs/master/CAs/SiteRM.pem -O /etc/grid-security/certificates/e52ac827.0
RUN cd /opt/snmpmon && git clone https://github.com/sdn-sense/nsi-snmpmon
RUN python3.12 -m pip install --no-cache-dir -r /opt/snmpmon/nsi-snmpmon/requirements.txt || exit $?
# setup.py install, not pip: pip would put the absolute data_files paths (/etc/httpd/...) under /usr/local.
RUN cd /opt/snmpmon/nsi-snmpmon && python3.12 setup.py install || exit $?

# Compilers and headers are only needed for the pip builds above (easysnmp, psutil, mod-wsgi).
RUN dnf -y remove gcc python3.12-devel net-snmp-devel openssl-devel httpd-devel && dnf -y autoremove && dnf clean all

EXPOSE 80 443

CMD ["/usr/local/bin/supervisord", "-c", "/etc/supervisord.conf"]
