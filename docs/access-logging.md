# HTTP Access Logging

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

HTTP connection-manager access logs can write one record for each completed
HTTP stream to a local file. Configure one or more file loggers and choose a
text or JSON format for each logger.

## Text format

```yaml
access_log:
  - name: envoy.access_loggers.file
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
      path: /var/log/envoy/requests.log
      log_format:
        text_format_source:
          inline_string: '%START_TIME% %REQ(:METHOD)% %PATH(NQ:PATH)% %RESPONSE_CODE% %DURATION%\n'
```

## JSON format

```yaml
access_log:
  - name: envoy.access_loggers.file
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
      path: /var/log/envoy/requests.jsonl
      log_format:
        json_format:
          method: '%REQ(:METHOD)%'
          path: '%PATH(NQ:PATH)%'
          status: '%RESPONSE_CODE%'
          duration_ms: '%DURATION%'
        omit_empty_values: true
```

Text formats support request and response headers, request paths and query
parameters, protocol, response status, route name, start time, duration, and
downstream socket addresses. JSON values are emitted as strings. Enabling
`omit_empty_values` includes only fields for which the formatter supplies a value.

The file sink appends records asynchronously. Each format controls its own
line endings, and a trailing newline can be included in a text format.
