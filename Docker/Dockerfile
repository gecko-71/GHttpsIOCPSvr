FROM scratch

ADD rootfs.tar /

WORKDIR /opt/gtermbox

ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV TERM=xterm-256color
ENV LD_LIBRARY_PATH=/opt/gtermbox:/opt/gtermbox/LIB:/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu

EXPOSE 8443/tcp
EXPOSE 8443/udp

ENTRYPOINT ["/opt/gtermbox/GTermBoxServer", "--bind", "0.0.0.0", "--port", "8443", "--tls", "tpOpenSSL"]
