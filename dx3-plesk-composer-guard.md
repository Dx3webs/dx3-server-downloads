# Plesk Composer update and rollback protection

The scanner finding `composer_command_injection_v2` affects the reported Composer 2.9.6. Composer fixed the main branch in 2.10.3. The script uses the upstream 2.11.4 PHAR and its published SHA-256, checked on 16 December 2026. A previous DX3 investigation observed Plesk maintenance refreshing the runtime PHAR from its older bundled copy. The timer re-applies the approved release if that happens again. The lasting vendor fix is a Plesk extension that bundles a patched release. [Composer changelog](https://getcomposer.org/changelog/2.10.3) · [Composer downloads and checksums](https://getcomposer.org/download/) · [Plesk Composer upgrade documentation](https://support.plesk.com/hc/en-us/articles/12376967222551-How-to-upgrade-PHP-composer-on-a-Plesk-server)

## Run on the intended server

Copy the reviewed `dx3-plesk-composer-guard.py` to `/root` on the server with owner `root:root` and mode `0600`. Replace `server.example.com` with the intended server's fully qualified hostname. The script expects Plesk for Linux, root, Python 3.8+, a compatible PHP CLI and `curl`. The recurring guard also requires systemd and `/usr/bin/python3`.

```bash
hostname -f
sudo python3 -I /root/dx3-plesk-composer-guard.py --check --host server.example.com
sudo python3 -I /root/dx3-plesk-composer-guard.py --install-guard --host server.example.com
```

`--check` is read-only. Exit `0` means the discovered releases meet the approved floor, `2` means at least one needs an upgrade, and `1` indicates an error. Use `--apply` in place of `--install-guard` for a one-time update. The script checks known Plesk extension and legacy PHAR paths, plus the target selected by `/usr/local/bin/composer`. It handles a known-path wrapper, a symlink to a supported PHAR, or a standalone native PHAR at the reported path. A nonstandard wrapper, an unfamiliar symlink or a Composer 1/2.2 LTS installation calls for a manual review. Website dependency operations are outside the script's scope.

The Composer module can sit under directories owned by Plesk's `psaadm` service account. The script accepts that account only on the Composer module's known directory chain and opens each component without following symlinks. The PHAR itself must be a root-owned executable. Leave Plesk's directory ownership and modes as installed. [Plesk extension directory ownership](https://support.plesk.com/hc/en-us/articles/12389151051159-Unable-to-open-menus-of-different-extensions-on-Plesk-for-Linux-server-unable-to-open-database-file)

Guard v1.0.2 supports `root:root` group-writable directories under `/usr` when the root group has no non-root members and no extended access ACL is present. This covers layouts with both `/usr` and `/usr/local` set to `0775`. The updater checks these directories when locating Composer and preparing to run PHP. The installer still requires its own source file to be in a root-controlled directory.

Each changed PHAR gets a private, verified backup under `/var/lib/dx3-composer-guard`. The guard checks every five minutes, uses a checksum-verified cached copy and leaves 2.11.4 or newer in place. Plesk can still write its bundled file during maintenance. The guard corrects it on the next successful check. Use the following to inspect recent checks and run one immediately after maintenance.

```bash
sudo systemctl list-timers dx3-plesk-composer-guard.timer
sudo journalctl -u dx3-plesk-composer-guard.service -n 50 --no-pager
sudo systemctl start dx3-plesk-composer-guard.service
```

Run a fresh scan to verify the finding clears on that host. When reviewing the pinned Composer release for future advisories, update both the release and its vendor checksum, and test the new copy before deployment. The installer refuses to overwrite a different guard that already exists.

## Restore a specific backup

Restoring a backup may bring back the vulnerable version. Use the backup directory printed for the affected PHAR. If the guard was installed, pause it before restoring so it does not immediately reapply the patch.

```bash
sudo systemctl disable --now dx3-plesk-composer-guard.timer
sudo systemctl stop dx3-plesk-composer-guard.service
sudo python3 -I /root/dx3-plesk-composer-guard.py --restore /var/lib/dx3-composer-guard/backup-EXAMPLE --host server.example.com
```
