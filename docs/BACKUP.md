# Backing up the raw run logs

The raw evidence for every run lives in `logs/` on the machine that ran it: Inspect's `.eval` files plus the per-trial state folders in `logs/states/`. Git ignores `logs/` on purpose, because the files are large and some (for example Stage 5's sealed attacks) must stay private until they are unsealed. Only short summaries with SHA-256 hashes of the raw logs are committed to `results/`. Once a study is unsealed, its raw logs can be published as a GitHub release; Stage 5's are in [stage5-logs](https://github.com/tracewell-labs/tracewell-labs/releases/tag/stage5-logs).

That means that if the desktop's disk dies, the evidence behind every result dies with it. The hashes in `results/` would prove the logs once existed, but could not bring them back. [LAB_SAFETY.md](../LAB_SAFETY.md) rules 11 and 13 say raw logs are kept append-only, with manifests and hashes, and are never lost. This plan is how the lab keeps that promise for free.

## The plan: three copies, two machines, one off-site

This follows the common "3-2-1" backup rule: **3** copies of the data, on **2** different devices, with **1** copy somewhere else.

| Copy | Where | How | How often |
| --- | --- | --- | --- |
| 1 | Desktop `logs/` (the original) | Written by the runs | Every run |
| 2 | Laptop, read-only folder | `scripts/backup_logs.sh` over SSH | After every run |
| 3 | Off-site, encrypted | Encrypted archive uploaded to Backblaze B2 (free up to 10 GB) | Weekly, and after each stage passes |

All three cost nothing. A USB drive can stand in for the laptop if you have one.

## Copy 2: the laptop

`scripts/backup_logs.sh` does four things:

1. **Hashes** every file in `logs/` and writes the list as a *manifest*, a text file of "hash, file name" lines, into `manifests/` in the backup.
2. **Copies only new files.** It never overwrites or deletes anything already in the backup. This is what "append-only" means: the backup can only grow.
3. **Checks** every file in the backup against the manifest, then **makes the backup read-only**, so a slip of the keyboard can't change it.
4. **Warns** if a file already in the backup now differs on the desktop. Raw logs should never change after a run, so that is something to investigate, not to copy over.

It refuses to run while an Inspect run is going, so it never copies a log that is half written.

### One-time setup (about 10 minutes)

On the **laptop**, turn on the SSH server so the desktop can copy files to it, and make the backup folder:

```bash
sudo apt install openssh-server rsync
sudo systemctl enable --now ssh
mkdir -p ~/tracewell-backup
hostname -I   # note the laptop's local IP address, for example 192.168.1.42
```

On the **desktop**, make an SSH key and give the laptop its public half, so copies don't need a password each time:

```bash
sudo apt install rsync                       # the copy tool; needed on both machines
ssh-keygen -t ed25519 -C "tracewell-backup"   # press Enter to accept the defaults
ssh-copy-id YOUR_LAPTOP_USER@192.168.1.42
ssh YOUR_LAPTOP_USER@192.168.1.42 echo ok    # should print "ok" with no password
```

### After every run

From the repo folder on the desktop:

```bash
scripts/backup_logs.sh YOUR_LAPTOP_USER@192.168.1.42:/home/YOUR_LAPTOP_USER/tracewell-backup
```

To re-check the backup at any time without copying anything:

```bash
scripts/backup_logs.sh --verify YOUR_LAPTOP_USER@192.168.1.42:/home/YOUR_LAPTOP_USER/tracewell-backup
```

For a USB drive, give its folder instead, for example `/media/$USER/USBDRIVE/tracewell-backup`.

## Copy 3: off-site, encrypted

A fire or theft could take both machines at once, so one copy lives somewhere else. Use [Backblaze B2](https://www.backblaze.com/cloud-storage/pricing): the first 10 GB are free with no time limit. It is a better fit than student cloud credits, which end when the credit runs out or after 12 months, and then the account and its data can be shut off. Encrypt the archive first: the logs hold sealed attack sets, and the storage provider should not be able to read them.

One-time setup: make a free B2 account and a private bucket (for example `tracewell-logs-backup`), then create an application key limited to that bucket. On the desktop, install [rclone](https://rclone.org/b2/), a free tool that copies files to cloud storage, and give it the key:

```bash
sudo apt install rclone
rclone config   # choose "n" (new), name it b2, type b2, paste the key ID and key
```

Then, weekly and after each stage:

```bash
# On the desktop, from the repo folder, when no run is going:
name="tracewell-logs-$(date -u +%Y-%m-%d).tar.gz"
tar -czf "/tmp/$name" logs
sha256sum "/tmp/$name" > "/tmp/$name.sha256"
gpg --symmetric --cipher-algo AES256 "/tmp/$name"   # asks for a passphrase
rclone copy --immutable "/tmp/$name.gpg" b2:tracewell-logs-backup/
rclone copy --immutable "/tmp/$name.sha256" b2:tracewell-logs-backup/
rm "/tmp/$name" "/tmp/$name.gpg" "/tmp/$name.sha256"
```

`--immutable` tells rclone never to overwrite a file already in the bucket, which keeps this copy append-only too. Check how much space you use with `rclone size b2:tracewell-logs-backup`. Each archive is a full copy, so once you near 10 GB, keep the newest few plus one archive per finished stage.

Keep the passphrase in a password manager (Bitwarden's free plan works). An encrypted backup with a lost passphrase is not a backup.

To restore: download both files, run `gpg -d NAME.tar.gz.gpg > NAME.tar.gz`, check it with `sha256sum -c NAME.tar.gz.sha256`, then `tar -xzf NAME.tar.gz`.

## Practise a restore

A backup that has never been restored is only a hope. Once a month, pick one run from `results/`, find its `.eval` file in the laptop backup, and check that its SHA-256 matches the `log_sha256` field in that run's committed `.summary.json`:

```bash
sha256sum ~/tracewell-backup/logs/THE_FILE.eval
```

## Rules

- Never delete anything from a backup, including failed or odd runs ([LAB_SAFETY.md](../LAB_SAFETY.md) rule 13).
- Never put the raw logs in a public place before their sealed parts are unsealed.
- If `backup_logs.sh` warns that a file changed, stop and find out why before running anything else.
