# Deploy the spike Relay on Ubuntu + Docker + existing Nginx

One container serves all three test variants at once:

| Variant | URL | How |
|---------|-----|-----|
| 1. Domain + Let's Encrypt | `wss://RELAY_DOMAIN` | host Nginx → `127.0.0.1:18080`, certificate from certbot |
| 2. IP + pinned self-signed | `wss://SERVER_IP:8443` | container serves TLS itself, clients pin the cert |
| 3. IP, plain | `ws://SERVER_IP:8080` | no TLS |

Safe on a shared server: the Compose project is named `freerein-spike` (so `down` only touches this relay), the
Nginx `map` variable is prefixed (`$freerein_connection_upgrade`), and only ports 8080/8443 and `127.0.0.1:18080` are used.
Never use `--profile domain` here: its Caddy container would try to take ports 80/443 from Nginx.
Your existing Nginx sites are not modified. A new server block is added for the relay subdomain only.
**Spike only:** there is no device authentication. Stop it when testing is done (step 8).

Replace `RELAY_DOMAIN`, `SERVER_IP` and `USER@SERVER` below with your values.

## 0. DNS

Create an `A` record (and `AAAA` if the server has IPv6) for `RELAY_DOMAIN` pointing to the server. Check it from the PC:
```powershell
Resolve-DnsName RELAY_DOMAIN
```

## 1. Copy the code (from the PC, PowerShell)

```powershell
cd d:\Programming\ASP.Net_Core\FreeRein\spike
tar -czf $env:TEMP\freerein-spike.tgz --exclude=bin --exclude=obj --exclude=data .dockerignore Spike.Common relay
scp $env:TEMP\freerein-spike.tgz USER@SERVER:~/
```

## 2. Unpack and check ports (on the server)

```bash
mkdir -p ~/freerein-spike && tar -xzf ~/freerein-spike.tgz -C ~/freerein-spike
cd ~/freerein-spike/relay
sudo ss -ltnp | grep -E ':(8080|8443|18080)\b' || echo "ports free"
```
If a port is taken, choose others in a `.env` file next to `docker-compose.yml`:
```bash
printf 'RELAY_PLAIN_PORT=8090\nRELAY_TLS_PORT=8453\nRELAY_NGINX_PORT=18090\n' > .env
```
(If you change `RELAY_NGINX_PORT`, also change `18080` in `nginx-freerein-relay.conf`.)

## 3. Self-signed certificate for variant 2

**Low memory on the server** (check `free -h`; the .NET SDK build needs ~1 GiB): build on the PC instead and skip
the `build` line below:
```powershell
cd d:\Programming\ASP.Net_Core\FreeRein\spike\relay; docker compose --profile nginx build
docker save -o $env:TEMP\freerein-relay-image.tar freerein/spike-relay:local
scp $env:TEMP\freerein-relay-image.tar USER@SERVER:~/
```
On the server: `docker load -i ~/freerein-relay-image.tar`, and start with `docker compose --profile nginx up -d --no-build`.

```bash
docker compose --profile nginx build
docker compose --profile nginx run --rm relay-nginx gen-cert --ip SERVER_IP --out /data/relay.pfx
```
**Copy the `SPKI pin : sha256/...` line.** The clients need it.

## 4. Start the relay

```bash
docker compose --profile nginx up -d
docker compose --profile nginx ps
curl -s http://127.0.0.1:18080/healthz      # {"ok":true,"rooms":0}
```

## 5. Nginx server block (variant 1)

```bash
sudo cp nginx-freerein-relay.conf /etc/nginx/sites-available/freerein-relay
sudo sed -i 's/RELAY_DOMAIN/relay.yourdomain.com/' /etc/nginx/sites-available/freerein-relay
sudo ln -s /etc/nginx/sites-available/freerein-relay /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```
If your Nginx only uses `/etc/nginx/conf.d/`, copy the file there as `freerein-relay.conf` instead.

## 6. TLS certificate (Let's Encrypt)

```bash
certbot --version || sudo apt install -y certbot python3-certbot-nginx
sudo certbot --nginx -d relay.yourdomain.com
```
certbot edits only the `freerein-relay` server block.

## 7. Firewall

```bash
sudo ufw status
sudo ufw allow 8080/tcp && sudo ufw allow 8443/tcp     # only if ufw is active; 80/443 are presumably open for Nginx already
```
If your hosting provider also has a firewall or security group, open 8080 and 8443 there too.

**Check all three variants from the server:**
```bash
curl -s  https://relay.yourdomain.com/healthz
curl -s  http://SERVER_IP:8080/healthz
curl -sk https://SERVER_IP:8443/healthz
```

## 8. Stop / remove after testing

```bash
cd ~/freerein-spike/relay && docker compose --profile nginx down
sudo rm /etc/nginx/sites-enabled/freerein-relay && sudo systemctl reload nginx
```
