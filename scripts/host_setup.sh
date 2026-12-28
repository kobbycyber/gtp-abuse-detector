#!/usr/bin/env bash
# Prepare an Ubuntu 24.04 host for every experiment in the paper (run as a
# sudo-capable user). Installs the lab tooling from the Ubuntu archive and a
# Python environment with the repository's pins in ~/venv-gtp.
#   scripts/host_setup.sh            then log out and in again (docker group)
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
printf "%s\n" "wireshark-common wireshark-common/install-setuid boolean false" | sudo debconf-set-selections
sudo DEBIAN_FRONTEND=noninteractive apt-get update -q
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
  docker.io docker-compose-v2 tshark tcpdump tcpreplay jq sysstat bc xz-utils \
  python3-venv python3-pip libreoffice-writer-nogui fonts-liberation fonts-dejavu-core \
  poppler-utils ca-certificates curl git
sudo usermod -aG docker "$USER"
sudo systemctl enable --now docker
sudo modprobe sctp || true          # NGAP between UERANSIM and the AMF
python3 -m venv "$HOME/venv-gtp"
"$HOME/venv-gtp/bin/pip" install -q --upgrade pip
"$HOME/venv-gtp/bin/pip" install -q scapy==2.7.0 pytest==8.4.2 scipy python-docx==1.2.0 reportlab==4.4.9 pypdfium2==5.13.0 pillow
docker --version; docker compose version; tshark --version 2>/dev/null | head -1 || true
"$HOME/venv-gtp/bin/python" -c 'import scapy,sys; print("python", sys.version.split()[0], "scapy", scapy.__version__)'
echo "done: use PY=$HOME/venv-gtp/bin/python with the Makefile targets"
