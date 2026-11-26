{
  "variables": {
    "sqlcipher_include_dir%": "",
    "sqlcipher_library%": "",
    "sqlcipher_crypto_library%": ""
  },
  "targets": [{
    "target_name": "pawtalk_dm_storage",
    "win_delay_load_hook": "true",
    "conditions": [
      ["OS=='win'", {
        "sources": ["dm-storage.c"],
        "include_dirs": ["<(sqlcipher_include_dir)"],
        "defines": ["NAPI_VERSION=8", "SQLITE_HAS_CODEC", "WIN32_LEAN_AND_MEAN", "NOMINMAX", "_WIN32_WINNT=0x0A00"],
        "msvs_settings": {
          "VCCLCompilerTool": { "AdditionalOptions": ["/std:c11"] }
        },
        "libraries": [
          "<(sqlcipher_library)", "<(sqlcipher_crypto_library)",
          "advapi32.lib", "bcrypt.lib", "crypt32.lib", "gdi32.lib", "user32.lib", "ws2_32.lib"
        ]
      }, {
        "type": "none"
      }]
    ]
  }]
}
