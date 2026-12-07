# Omarchy keyring issue PoC

The synthetic PoC models the *shape* of the evidence observed on one Omarchy installation:

1. A `default` alias selects `Default_Keyring.keyring`.
2. A second file named `Default_keyring.keyring` exists. Linux treats the uppercase and lowercase `K` names as distinct files.
3. The lower-case `Default_keyring.keyring` fixture is a plaintext `[keyring]` candidate containing an unescaped bare line immediately after a `secret=` property.
4. The separate selected-keyring/PAM unlock signal is modelled independently. A PAM no-password event can explain an automatic-unlock failure, but it does not prove the malformed sibling caused that failure.
5. The PoC repairs a copy of the *synthetic plaintext fixture* and verifies that the known synthetic value round-trips. It leaves the source fixture, selected binary placeholder, and alias unchanged.

Run:

```bash
stufy poc --keep
```

This writes synthetic data below `./artifacts/`. It does not use, copy, inspect, or modify the real `~/.local/share/keyrings` directory.

## What this PoC establishes

It establishes that the shared Stufy detector can recognize the deliberately generated malformed key-file pattern, and that the narrow demonstration repair can normalize that known fixture without changing its synthetic logical secret. The current fixture verifier is Stufy's own deterministic decoder; v0.2.0 does not invoke the GNOME Keyring daemon or GLib runtime to independently parse the repaired file.

## What this PoC does not establish

- It does not prove the actual user's lower-case file contains a multiline secret. Run `stufy diagnose` locally to inspect that file's syntax without exposing values.
- It does not prove which application wrote any real damaged file.
- It does not decrypt or unlock an encrypted keyring.
- It does not prove that the two file events share one root cause.
- It does not implement a production-safe repair algorithm for arbitrary GNOME Keyring files.

Do not present synthetic fixture output as a live-machine forensic result. Label it as an isolated reproduction.
