## firewall setup

Make sure to add appropriate firewall setups for your bird port.
Some examples of setups from ufw

```
# ufw status verbose
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), deny (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
(...snipped...)
179/tcp                    ALLOW       169.254.169.254            # bgp inbound (v4, rs, constant)
179/tcp                    ALLOW       185.1.125.0/30             # bgp inbound (v4, rs, fourixp)
179/tcp                    ALLOW       100.66.87.254              # bgp inbound (v4, rs, bgpxchg4, fremont)
179/tcp                    ALLOW       100.66.127.254             # bgp inbound (v4, rs, bgpxchg4, kansas)
179/tcp                    ALLOW       2001:19f0:ffff::1          # bgp inbound (v6, rs, constant)
179/tcp                    ALLOW       2001:7f8:d0::8b7c:0/30     # bgp inbound (v6, rs, fourixp)
179/tcp                    ALLOW       2a0e:8f01:1000:22::1       # bgp inbound (v6, rs, bgpxchg6, fremont)
179/tcp                    ALLOW       2a0e:8f01:1000:32::1       # bgp inbound (v6, rs, bgpxchg6, kansas)
(...snipped...)
```