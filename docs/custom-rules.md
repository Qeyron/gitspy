# Custom Rules

## Secret Rules

Add custom patterns in `.gitspy.yml`:

```yaml
secrets:
  custom_rules:
    - id: internal-token
      name: Internal Service Token
      pattern: "IST_[A-Za-z0-9]{32}"
      severity: high
```

## Ignore Paths

```yaml
secrets:
  ignore_paths:
    - "**/vendor/**"
    - "**/*.test.ts"
    - "**/fixtures/**"
```

## SCA Ignore

```yaml
sca:
  ignore_cves:
    - CVE-2021-12345
  severity_threshold: "high"
```

## Pattern Languages

```yaml
patterns:
  languages:
    - python
    - javascript
    - typescript
    - go
    - rust
    - java
```
