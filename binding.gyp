{
  "targets": [
    {
      "target_name": "envoy_ticket_keys",
      "sources": ["native/session-ticket-keys.cc"],
      "cflags_cc": ["-std=c++20", "-Wno-deprecated-declarations"],
      "xcode_settings": {
        "CLANG_CXX_LANGUAGE_STANDARD": "c++20"
      },
      "msvs_settings": {
        "VCCLCompilerTool": {
          "LanguageStandard": "stdcpp20"
        }
      }
    }
  ]
}
