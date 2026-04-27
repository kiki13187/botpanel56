# Bot Panel (style Pterodactyl) — VPS Setup

Panel web pour créer/démarrer/arrêter des bots Discord via **PM2**, avec une interface type Pterodactyl.

## Fonctionnalités

- **Console live** (logs PM2 en temps réel)
- **Gestionnaire de fichiers** par bot (liste/éditeur/upload/download)
- **Multi-clients** (users) avec rôles `admin` / `user`

## Prérequis VPS

- Debian 12 / Ubuntu 22.04+ (root ou sudo)
- Un port libre (par défaut `8080`)

## Installation (VPS)

1) Copier ce dépôt sur le VPS (ou `git clone`), puis :

```bash
chmod +x setup.sh
PANEL_PORT=8080
sudo ./setup.sh install
```

2) Ouvrir le panel :

- `http://IP_DU_VPS:8080` (redirige vers `/login`)

Identifiants:
- `admin`
- mot de passe affiché à la fin de `setup.sh install` (et stocké dans `/opt/bot-panel/app/.env`)

Création clients:
- Connecte-toi en admin puis onglet **Clients**.

## Commandes utiles

- Status service: `systemctl status bot-panel`
- Logs panel: `journalctl -u bot-panel -f`
- Liste PM2 (bots): `sudo -u botpanel pm2 ls`
- Fichiers bots: `/opt/bot-panel/app/botdata/<port>/`

## Reverse-proxy Nginx (optionnel)

- Exemple de config: `deploy/nginx-bot-panel.conf` (adapter le port si besoin)

## Sécurité (important)

- Le panel est exposé par défaut en HTTP (pas de TLS).
- Mettez un reverse-proxy TLS (Let’s Encrypt) avant d’exposer au public.
- Les tokens Discord sont chiffrés en base **mais** les fichiers bot JS contiennent le token (permissions restreintes).
- Restreignez via firewall (UFW / Security Group) aux IPs autorisées.
