{
  "targets": [{
    "target_name": "pawtalk_friends_dpapi",
    "win_delay_load_hook": "true",
    "conditions": [["OS=='win'", {
      "sources": ["dpapi.c"],
      "defines": ["NAPI_VERSION=8", "WIN32_LEAN_AND_MEAN", "_WIN32_WINNT=0x0A00"],
      "libraries": ["crypt32.lib"]
    }, { "type": "none" }]]
  }]
}
