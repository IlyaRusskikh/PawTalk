#include <napi.h>
#include <windows.h>
#include <winternl.h>
#include <userconsentverifierinterop.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Security.Credentials.UI.h>
#include <atomic>
#include <cstring>

// EAR-16 qualification addon. Main must remain disconnected until the installed
// Windows client has passed an interactive Hello verification and lifecycle QA.
namespace {
using winrt::Windows::Security::Credentials::UI::UserConsentVerificationResult;
using winrt::Windows::Security::Credentials::UI::UserConsentVerifier;
using winrt::Windows::Security::Credentials::UI::UserConsentVerifierAvailability;
std::atomic<bool> verificationInFlight{false};

const char* availabilityStatus(UserConsentVerifierAvailability value) {
  switch (value) {
    case UserConsentVerifierAvailability::Available: return "available";
    case UserConsentVerifierAvailability::DeviceNotPresent: return "device-missing";
    case UserConsentVerifierAvailability::NotConfiguredForUser: return "not-configured";
    case UserConsentVerifierAvailability::DisabledByPolicy: return "policy-denied";
    case UserConsentVerifierAvailability::DeviceBusy: return "busy";
    default: return "error";
  }
}

bool supportedBuild() {
  using RtlGetVersionFn = LONG (WINAPI *)(PRTL_OSVERSIONINFOW);
  const auto ntdll = GetModuleHandleW(L"ntdll.dll");
  const auto getVersion = ntdll ? reinterpret_cast<RtlGetVersionFn>(GetProcAddress(ntdll, "RtlGetVersion")) : nullptr;
  if (!getVersion) return false;
  RTL_OSVERSIONINFOW version{};
  version.dwOSVersionInfoSize = sizeof(version);
  return getVersion(&version) == 0 && version.dwMajorVersion == 10 && version.dwBuildNumber >= 22000;
}

bool ownWindow(HWND hwnd) {
  DWORD pid = 0;
  return hwnd && IsWindow(hwnd) && GetWindowThreadProcessId(hwnd, &pid) != 0 && pid == GetCurrentProcessId();
}

Napi::Value resolved(Napi::Env env, const char* status) {
  auto deferred = Napi::Promise::Deferred::New(env);
  deferred.Resolve(Napi::String::New(env, status));
  return deferred.Promise();
}

class HelloWork final : public Napi::AsyncWorker {
 public:
  HelloWork(Napi::Env env, HWND hwnd, bool verify)
      : Napi::AsyncWorker(env), deferred_(Napi::Promise::Deferred::New(env)),
        hwnd_(hwnd), verify_(verify) {}

  Napi::Promise promise() const { return deferred_.Promise(); }

  void Execute() override {
    status_ = "unavailable";
    try {
      if (!supportedBuild()) return;
      winrt::init_apartment(winrt::apartment_type::multi_threaded);
      struct Apartment { ~Apartment() { winrt::uninit_apartment(); } } apartment;
      const auto available = availabilityStatus(UserConsentVerifier::CheckAvailabilityAsync().get());
      if (std::strcmp(available, "available") != 0) { status_ = available; return; }
      if (!verify_) { status_ = "available"; return; }
      if (!ownWindow(hwnd_)) return;
      // The message is fixed here, never supplied by renderer or IPC input.
      winrt::hstring message{L"Confirm access to Paw"};
      auto interop = winrt::get_activation_factory<UserConsentVerifier, ::IUserConsentVerifierInterop>();
      auto operation = winrt::capture<winrt::Windows::Foundation::IAsyncOperation<UserConsentVerificationResult>>(
          interop, &::IUserConsentVerifierInterop::RequestVerificationForWindowAsync,
          hwnd_, reinterpret_cast<HSTRING>(winrt::get_abi(message)));
      switch (operation.get()) {
        case UserConsentVerificationResult::Verified: status_ = "verified"; break;
        case UserConsentVerificationResult::Canceled: status_ = "cancelled"; break;
        case UserConsentVerificationResult::DeviceNotPresent: status_ = "device-missing"; break;
        case UserConsentVerificationResult::NotConfiguredForUser: status_ = "not-configured"; break;
        case UserConsentVerificationResult::DisabledByPolicy: status_ = "policy-denied"; break;
        case UserConsentVerificationResult::DeviceBusy: status_ = "busy"; break;
        case UserConsentVerificationResult::RetriesExhausted: status_ = "retries-exhausted"; break;
        default: status_ = "error"; break;
      }
    } catch (...) {
      status_ = "error";
    }
  }

  void OnOK() override {
    if (verify_) {
      // A late success for a destroyed/replaced window cannot authorize access.
      if (status_ == "verified" && !ownWindow(hwnd_)) status_ = "unavailable";
      verificationInFlight.store(false);
    }
    deferred_.Resolve(Napi::String::New(Env(), status_));
  }

  void OnError(const Napi::Error&) override {
    if (verify_) verificationInFlight.store(false);
    deferred_.Resolve(Napi::String::New(Env(), "error"));
  }

 private:
  Napi::Promise::Deferred deferred_;
  HWND hwnd_;
  bool verify_;
  const char* status_ = "unavailable";
};

Napi::Value availability(const Napi::CallbackInfo& info) {
  if (!supportedBuild()) return resolved(info.Env(), "unavailable");
  if (verificationInFlight.load()) return resolved(info.Env(), "busy");
  auto* work = new HelloWork(info.Env(), nullptr, false);
  auto promise = work->promise();
  work->Queue();
  return promise;
}

Napi::Value verify(const Napi::CallbackInfo& info) {
  if (info.Length() != 1 || !info[0].IsBuffer() || !supportedBuild())
    return resolved(info.Env(), "unavailable");
  auto bytes = info[0].As<Napi::Buffer<uint8_t>>();
  if (bytes.Length() != sizeof(HWND)) return resolved(info.Env(), "unavailable");
  HWND hwnd = nullptr;
  std::memcpy(&hwnd, bytes.Data(), sizeof(hwnd));
  if (!ownWindow(hwnd)) return resolved(info.Env(), "unavailable");
  if (verificationInFlight.exchange(true)) return resolved(info.Env(), "busy");
  try {
    auto* work = new HelloWork(info.Env(), hwnd, true);
    auto promise = work->promise();
    work->Queue();
    return promise;
  } catch (...) {
    verificationInFlight.store(false);
    return resolved(info.Env(), "unavailable");
  }
}
}  // namespace

Napi::Object Init(Napi::Env env, Napi::Object exports) {
  exports.Set("availability", Napi::Function::New(env, availability));
  exports.Set("verify", Napi::Function::New(env, verify));
  return exports;
}
NODE_API_MODULE(pawtalk_hello, Init)
