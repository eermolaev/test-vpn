# Project rules

## Bump the app version with every change

Every change to the app (code under `core/`, `android/`, `apple/`) raises the
version in the same commit. Use semantic versioning: patch (`0.1.0` →
`0.1.1`) for fixes, minor (`0.1.1` → `0.2.0`) for new features or behavior,
major only when asked. Documentation-only or tooling-only changes do not
bump it.

The version lives in several places; change all of them together, to the
same value:

- `core/daemon/daemon.go`: `const Version`
- `core/bridge/bridge.go`: `const Version`
- `android/app/build.gradle.kts`: `versionName`, and increment `versionCode` by 1
- `apple/project.yml`: `MARKETING_VERSION`, and increment `CURRENT_PROJECT_VERSION` by 1

Check that nothing was missed:

```sh
git grep -nE 'Version = "|versionName|versionCode|MARKETING_VERSION|CURRENT_PROJECT_VERSION'
```
