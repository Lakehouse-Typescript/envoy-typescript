# URI-template route matching and rewrites

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

Routes can use Envoy URI templates to match structured paths and reuse named
path values in upstream rewrites. The implementation follows the v1.40.2
`UriTemplateMatchConfig` and `UriTemplateRewriteConfig` APIs.

## Configure a route

```yaml
match:
  path_match_policy:
    name: envoy.path.match.uri_template.uri_template_matcher
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.path.match.uri_template.v3.UriTemplateMatchConfig
      path_template: /catalog/v{version}/items/{id}/{file=**}.pdf
route:
  cluster: backend
  path_rewrite_policy:
    name: envoy.path.rewrite.uri_template.uri_template_rewriter
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.path.rewrite.uri_template.v3.UriTemplateRewriteConfig
      path_template_rewrite: /api/v{version}/records/{id}/{file}.pdf
```

A request for `/catalog/v2/items/42/reports/annual.pdf?view=full` is sent
upstream as `/api/v2/records/42/reports/annual.pdf?view=full`. The request also
includes `x-envoy-original-path` with the incoming path and query.

## Template behavior

- `*` matches a non-empty path component.
- `**` spans zero or more path components and is the last wildcard operator.
- `{name}` captures one path component, and `{name=pattern}` applies a path
  pattern to the captured value.
- Named variables can appear alongside literal text, as in `v{version}` or
  `{file}.json`.
- A match template can declare up to five unique variables. Rewrite templates
  can reuse those variables and arrange them in the desired upstream path.
- Match and rewrite templates start with `/` and support up to 256 characters.

Template matching applies to the path portion of the request. The query string
continues with the rewritten upstream path.

## Upstream references

- [URI-template match API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/path/match/uri_template/v3/uri_template_match.proto)
- [URI-template rewrite API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/path/rewrite/uri_template/v3/uri_template_rewrite.proto)
- [Envoy v1.40.2 URI-template implementation](https://github.com/envoyproxy/envoy/tree/v1.40.2/source/extensions/path/uri_template_lib)
