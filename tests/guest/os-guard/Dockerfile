FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    linux-image-amd64 initramfs-tools systemd-sysv udev iproute2 diffutils nftables kmod && \
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin azazel-os-hold && \
    update-initramfs -u -k all && test -f /boot/initrd.img-*
COPY guard-*.service /etc/systemd/system/
COPY probe.sh /opt/probe.sh
