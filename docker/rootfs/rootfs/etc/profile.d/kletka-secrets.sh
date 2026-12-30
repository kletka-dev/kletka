if [ -r /etc/kletka/secrets.env ]; then
    set -a
    . /etc/kletka/secrets.env
    set +a
fi
