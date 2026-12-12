#!/bin/sh
# Install the Azazel field console prototype on the pilot tablet (run as root
# from a checkout): copies tools/field_console to /opt/azazel-field-console and
# enables azazel-field-console.service on 127.0.0.1:8450.
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "root で実行してください。" >&2
    exit 1
fi

src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
dest=/opt/azazel-field-console

install -d -m 0755 -o root -g root "$dest" "$dest/static"
for f in server.py console_state.py netroles.py mioroute.py dashboard.py host_resources.py nexus_view.py recommission.py mio_ja.json qr.py usershape.py; do
    install -m 0644 -o root -g root "$src/$f" "$dest/$f"
done
for f in index.html app.css app.js cop.css cop.js labels.json LICENSE-lucide.txt mark.png; do
    install -m 0644 -o root -g root "$src/static/$f" "$dest/static/$f"
done
install -d -m 0755 -o root -g root /etc/azazel/field-console
install -d -m 0700 -o root -g root /var/lib/azazel/field-console/netroles
install -d -m 0755 -o root -g root /var/lib/azazel/field-console/advice
install -d -m 0755 -o root -g root /var/lib/azazel/field-console/recommission
install -m 0644 -o root -g root "$src/azazel-field-console.service" /etc/systemd/system/azazel-field-console.service
install -m 0644 -o root -g root "$src/azazel-field-recommission.service" /etc/systemd/system/azazel-field-recommission.service
install -m 0644 -o root -g root "$src/azazel-field-usershape.service" /etc/systemd/system/azazel-field-usershape.service
install -m 0644 -o root -g root "$src/azazel-field-usershape.timer" /etc/systemd/system/azazel-field-usershape.timer

systemctl daemon-reload
systemctl enable --now azazel-field-console.service
systemctl enable azazel-field-recommission.service
systemctl enable --now azazel-field-usershape.timer
systemctl --no-pager --lines=0 status azazel-field-console.service || true
echo "http://127.0.0.1:8450/ で開けます。"
echo "画面からの組み直しには、/etc/azazel/field-console/ に owner.seed（root 0600）・owner.pub・"
echo "lite-enrollment.template.json と、/var/lib/azazel/field-console/recommission/approval-seq（最後に使った連番）が要ります。"
