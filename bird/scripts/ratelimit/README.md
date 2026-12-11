## immediate IP block setup

1. enable enp1s0
```
#!/bin/sh
sudo xdp-filter load -m native -p allow enp1s0
sudo xdp-loader status
```

2. Add filter service: `sudo vi /etc/systemd/system/xdp-filter.service`
```sh
[Unit]
Description=XDP Firewall on enp1s0
After=sys-subsystem-net-devices-enp1s0.device
Requires=sys-subsystem-net-devices-enp1s0.device

[Service]
Type=oneshot
RemainAfterExit=yes

ExecStart=/usr/bin/env xdp-filter load -m native -p allow enp1s0
ExecStop=/usr/bin/env xdp-filter unload enp1s0

[Install]
WantedBy=multi-user.target
```

3. Add persistent filter
```
sudo mkdir -p /etc/xdp-filter
sudo nano /etc/xdp-filter/blocked-sources.txt
# One IP address per line
# ...
# ...
```

4. Apply rule service on bootup `sudo vi /usr/local/sbin/xdp-apply-rules`
```
FILE=/etc/xdp-filter/blocked-sources.txt

[ -f "$FILE" ] || exit 0

while IFS= read -r ip || [ -n "$ip" ]; do
    case "$ip" in
        ''|\#*) continue ;;
    esac

    xdp-filter ip -m src "$ip"
done < "$FILE"
```

5. Do system edit `systemctl edit xdp-filter`
```
[Service]
ExecStartPost=/usr/local/sbin/xdp-apply-rules
```

5. Enable xdp-filter

## Initial Apply

1. Save file to /etc/nftables.d/edge-protection.nft
2. Backup: `sudo nft list ruleset > /root/nftables-before-ddos.nft`
3. Check config: `sudo nft -c -f /etc/nftables.d/edge-protection.nft`
4. Apply: `sudo nft -f /etc/nftables.d/edge-protection.nft`
5. Confirm: `sudo nft -a list table netdev edge_protect`

## Persistence

1. Add this in `/etc/nftables.conf` at the bottom
```
include "/etc/nftables.d/edge-protection.nft"
```

2. Confirm there is no problem (`sudo nft -c -f /etc/nftables.conf`)

3. Checking drops
```
sudo watch -n 2 'nft -a list chain netdev edge_protect wan_ingress'
```