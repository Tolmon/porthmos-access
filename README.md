# porthmos-access

The access layer of [Porthmos](https://github.com/Tolmon/porthmos): SSH connections (`porthmos-ssh`), SSH keys and `authorized_keys` files (`porthmos-keys`) and port forwarding (`porthmos-tunnel`). `porthmos-ssh` and `porthmos-tunnel` depend on `porthmos-vfs`; `porthmos-keys` depends on no Porthmos crate.

Depend on it by tag:

```toml
porthmos-ssh = { git = "https://github.com/Tolmon/porthmos-access", tag = "v0.1.0" }
```

To work on it together with the desktop, run `scripts/link-access.sh <path-to-this-checkout>` in the desktop repository.
