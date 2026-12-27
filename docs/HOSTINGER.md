# Hosting IAM and ChessPlatform on one Hostinger VM

Written from the `master` branches. **Not yet run on a Linux server.** Run the blocks in order, in the same SSH
session (later blocks use the variables set in step 1).

```
internet ─ nginx :443 ─┬─ login.yourdomain.com ─ iam.service   127.0.0.1:9000 ─ MySQL "iam"
                       └─ chess.yourdomain.com ─ chess.service 127.0.0.1:8080 ─ MySQL "chess"
                                                 chess-coach.service (background worker)
```

## 0. Before you start

- **VM:** Ubuntu 24.04 (not Debian, and not MariaDB: the tables need MySQL 8). 4 GB RAM or more.
- **Domain:** two names. In the DNS zone add two **A records**, `login` and `chess`, both to the VM's IP address.
- **Mail:** an SMTP account (host, user, password; port 465 or 587). Without it nobody gets a sign-up code, and the IAM refuses to start in public mode.
- **Hostinger panel:** if its firewall is on, allow TCP 22, 80 and 443.

## 1. Prepare the VM (`ssh root@VM_IP`)

```bash
export LOGIN=login.yourdomain.com CHESS=chess.yourdomain.com
```

```bash
apt update && apt upgrade -y && apt install -y build-essential curl git mysql-server stockfish nginx certbot python3-certbot-nginx ufw
```

```bash
fallocate -l 4G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile && echo '/swapfile none swap sw 0 0' >> /etc/fstab
```

```bash
ufw allow OpenSSH && ufw allow 'Nginx Full' && ufw --force enable
```

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y && . "$HOME/.cargo/env" && mkdir -p ~/src
```

## 2. Get the source (VM)

All three repositories are on GitHub; a clone takes their `master` branch. Keep the folder names `IAM`, `ChessPlatform` and
`LogBook`: the builds look for them and Linux is case-sensitive.

```bash
cd ~/src && git clone https://github.com/kabiland-15/IAM.git IAM && git clone https://github.com/kabiland-15/ChessPlatform.git ChessPlatform && git clone https://github.com/kabiland-15/LogBook.git LogBook
```

## 3. Build (VM)

```bash
cd ~/src/IAM && cargo build --release -p iam-server && cd ~/src/ChessPlatform && cargo build --release -p server
```

## 4. Databases

```bash
IAM_OWNER=$(openssl rand -hex 24) IAM_APP=$(openssl rand -hex 24) CHESS_OWNER=$(openssl rand -hex 24) CHESS_APP=$(openssl rand -hex 24)
```

```bash
sed "s/CHANGE-ME-migrate/$IAM_OWNER/; s/CHANGE-ME-app/$IAM_APP/" ~/src/IAM/deploy/mysql-setup.sql | mysql
```

```bash
sed "s/CHANGE-ME-migrate/$CHESS_OWNER/; s/CHANGE-ME-app/$CHESS_APP/" ~/src/ChessPlatform/deploy/mysql-setup.sql | mysql
```

## 5. IAM

Install the program and the settings file:

```bash
id iam >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin iam
install -d /opt/iam && install -m 755 ~/src/IAM/target/release/iam-server /opt/iam/
install -d -m 750 -o root -g iam /etc/iam && install -d -m 750 -o iam -g iam /var/log/iam
install -m 640 -o root -g iam ~/src/IAM/deploy/iam.env.example /etc/iam/iam.env
sed -i "s|https://login.example.com|https://$LOGIN|; s|CHANGE-ME-app|$IAM_APP|; s|PUT-32-RANDOM-BYTES-BASE64-HERE|$(openssl rand -base64 32)|; s|PUT-ANOTHER-32-RANDOM-BYTES-BASE64-HERE|$(openssl rand -base64 32)|" /etc/iam/iam.env
```

Now edit the mail lines (`nano /etc/iam/iam.env`). **Keep the double quotes**: a later command reads this file with the shell.

```
IAM_SMTP_URL="smtps://USER:PASSWORD@smtp.yourprovider.com:465"
IAM_MAIL_FROM="Accounts <no-reply@yourdomain.com>"
```

A `@` inside the user name or password is written `%40`. For **Continue with Google**, also set `IAM_GOOGLE_CLIENT_ID` and
`IAM_GOOGLE_CLIENT_SECRET`, with the redirect URI `https://login.yourdomain.com/login/google/callback` in Google Cloud.

**Copy `IAM_KEK` and `IAM_HMAC_KEY` to somewhere off this machine.** Without them the stored keys cannot be opened.

Administrator list (for `/admin`):

```bash
printf '[{"email":"YOUR-ADDRESS","name":"Kabilan"}]\n' > /etc/iam/admin-users.json && chown root:iam /etc/iam/admin-users.json && chmod 640 /etc/iam/admin-users.json
```

Tables, then rights for the running service:

```bash
cd /tmp && sudo -u iam bash -c "set -a; . /etc/iam/iam.env; IAM_DATABASE_URL=mysql://iam_migrate:$IAM_OWNER@127.0.0.1:3306/iam; exec /opt/iam/iam-server migrate"
```

```bash
DB=iam bash ~/src/IAM/deploy/grant-app-user.sh
```

Start it:

```bash
cp ~/src/IAM/deploy/iam.service ~/src/IAM/deploy/iam-partitions.service ~/src/IAM/deploy/iam-partitions.timer /etc/systemd/system/
sed "s|iam_app:$IAM_APP@|iam_migrate:$IAM_OWNER@|" /etc/iam/iam.env > /etc/iam/iam-owner.env && chmod 600 /etc/iam/iam-owner.env
systemctl daemon-reload && systemctl enable --now iam iam-partitions.timer
```

```bash
sleep 3; curl -s http://127.0.0.1:9000/health; echo; systemctl start iam-partitions.service && echo partitions-ok
```

Register chess with the sign-in service:

```bash
cd /tmp && sudo -u iam bash -c "set -a; . /etc/iam/iam.env; exec /opt/iam/iam-server setup-chess --chess-origin https://$CHESS"
```

## 6. Chess

```bash
cd ~/src/ChessPlatform && bash deploy/linux/install.sh
```

```bash
sed -i "s|https://login.example.com|https://$LOGIN|g; s|https://chess.example.com|https://$CHESS|g; s|CHANGE-ME-app@|$CHESS_APP@|" /etc/chess/chess.env
```

On a VM with 1 or 2 CPU cores, also set `CHESS_ANALYSIS_THREADS=1`.

```bash
cd /tmp && sudo -u chess env CHESS_DATABASE_URL="mysql://chess_migrate:$CHESS_OWNER@127.0.0.1:3306/chess" CHESS_LOG_DIR=/var/log/chess /opt/chess/chess-server migrate
```

```bash
systemctl enable --now chess chess-coach && sleep 3 && curl -s http://127.0.0.1:8080/api/v1/health; echo
```

## 7. Certificates and nginx

Certificates first (the configuration files point at them):

```bash
certbot certonly --nginx -d $LOGIN && certbot certonly --nginx -d $CHESS
```

```bash
sed "s/login\.example\.com/$LOGIN/g" ~/src/IAM/deploy/nginx.conf > /etc/nginx/conf.d/iam.conf
```

```bash
sed "s/chess\.example\.com/$CHESS/g" ~/src/ChessPlatform/deploy/nginx.conf > /etc/nginx/conf.d/chess.conf
```

```bash
nginx -t && systemctl reload nginx
```

## 8. Check

1. `https://login.yourdomain.com` shows the sign-in page.
2. Register with your administrator address, using a name that contains "Kabilan". The code arrives by mail.
3. `https://login.yourdomain.com/admin` opens.
4. `https://chess.yourdomain.com` signs you in without a second password. Play a move against the engine.
5. `reboot`, then check both sites again.

If something fails: `journalctl -u iam -n 50`, `journalctl -u chess -n 50`, `tail /var/log/nginx/error.log`.

## Afterwards

- **Backups:** schedule `deploy/backup.sh` of both repositories and copy the files off the VM.
- **Updating:** `for r in IAM ChessPlatform LogBook; do git -C ~/src/$r pull --ff-only; done`, repeat step 3, `install` the new program, run `migrate` (and for the IAM, `grant-app-user.sh`), then `systemctl restart iam chess chess-coach`. Back up first. These two migrate commands need the owner passwords; the IAM's is in `/etc/iam/iam-owner.env`, so write the chess one down.
- **Security:** log in to the VM with an SSH key, and turn on 2-step verification for the administrator's mailbox. The sign-in and admin code has had no independent security review.
