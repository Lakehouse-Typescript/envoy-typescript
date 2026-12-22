#include <node.h>
#include <node_buffer.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

#if defined(__linux__)
#include <arpa/inet.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6/ip6_tables.h>
#include <sys/socket.h>
#endif

#include <array>
#include <cstring>
#include <memory>
#include <mutex>
#include <vector>

namespace {

using v8::Array;
using v8::Boolean;
using v8::Context;
using v8::Exception;
using v8::External;
using v8::FunctionCallbackInfo;
using v8::Isolate;
using v8::Local;
using v8::Object;
using v8::String;
using v8::Value;

struct TicketKey {
  std::array<unsigned char, 16> name;
  std::array<unsigned char, 32> hmac_key;
  std::array<unsigned char, EVP_MAX_KEY_LENGTH> aes_key;
};

struct TicketKeyRing {
  std::vector<TicketKey> keys;

  ~TicketKeyRing() {
    if (!keys.empty()) OPENSSL_cleanse(keys.data(), keys.size() * sizeof(TicketKey));
  }
};

static_assert(EVP_MAX_KEY_LENGTH >= 32);

std::once_flag ring_index_once;
int ring_ex_index = -1;

void free_ticket_key_ring(void*, void* value, CRYPTO_EX_DATA*, int, long, void*) {
  delete static_cast<TicketKeyRing*>(value);
}

int ticket_key_callback(SSL* ssl, unsigned char* key_name, unsigned char* iv,
                        EVP_CIPHER_CTX* cipher_context, HMAC_CTX* hmac_context,
                        int encrypt) {
  SSL_CTX* ssl_context = SSL_get_SSL_CTX(ssl);
  auto* ring = static_cast<TicketKeyRing*>(SSL_CTX_get_ex_data(ssl_context, ring_ex_index));
  if (ring == nullptr || ring->keys.empty()) return -1;

  const EVP_CIPHER* cipher = EVP_aes_256_cbc();
  if (encrypt != 0) {
    const TicketKey& key = ring->keys.front();
    std::memcpy(key_name, key.name.data(), key.name.size());
    if (RAND_bytes(iv, EVP_CIPHER_iv_length(cipher)) != 1
        || EVP_EncryptInit_ex(cipher_context, cipher, nullptr, key.aes_key.data(), iv) != 1
        || HMAC_Init_ex(hmac_context, key.hmac_key.data(),
                        static_cast<int>(key.hmac_key.size()), EVP_sha256(), nullptr) != 1) {
      return -1;
    }
    return 1;
  }

  for (size_t index = 0; index < ring->keys.size(); ++index) {
    const TicketKey& key = ring->keys[index];
    if (std::memcmp(key.name.data(), key_name, key.name.size()) != 0) continue;
    if (HMAC_Init_ex(hmac_context, key.hmac_key.data(),
                     static_cast<int>(key.hmac_key.size()), EVP_sha256(), nullptr) != 1
        || EVP_DecryptInit_ex(cipher_context, cipher, nullptr, key.aes_key.data(), iv) != 1) {
      return -1;
    }
    return index == 0 ? 1 : 2;
  }

  return 0;
}

void throw_type_error(Isolate* isolate, const char* message) {
  isolate->ThrowException(Exception::TypeError(
      String::NewFromUtf8(isolate, message).ToLocalChecked()));
}

void attach_ticket_keys(const FunctionCallbackInfo<Value>& args) {
  Isolate* isolate = args.GetIsolate();
  Local<Context> context = isolate->GetCurrentContext();
  if (args.Length() != 2 || !args[0]->IsExternal() || !args[1]->IsArray()) {
    throw_type_error(isolate, "attach requires an SSL_CTX external and an array of key buffers");
    return;
  }

  auto* ssl_context = static_cast<SSL_CTX*>(args[0].As<External>()->Value());
  if (ssl_context == nullptr) {
    throw_type_error(isolate, "the native SSL_CTX is unavailable");
    return;
  }

  Local<Array> key_values = args[1].As<Array>();
  if (key_values->Length() == 0) {
    isolate->ThrowException(Exception::RangeError(
        String::NewFromUtf8Literal(isolate, "the session ticket key ring cannot be empty")));
    return;
  }

  auto ring = std::make_unique<TicketKeyRing>();
  ring->keys.reserve(key_values->Length());
  for (uint32_t index = 0; index < key_values->Length(); ++index) {
    Local<Value> value;
    if (!key_values->Get(context, index).ToLocal(&value)
        || !node::Buffer::HasInstance(value)
        || node::Buffer::Length(value) != 80) {
      isolate->ThrowException(Exception::RangeError(
          String::NewFromUtf8Literal(isolate, "each session ticket key must contain exactly 80 bytes")));
      return;
    }

    const auto* bytes = reinterpret_cast<const unsigned char*>(node::Buffer::Data(value));
    TicketKey key{};
    std::memcpy(key.name.data(), bytes, key.name.size());
    std::memcpy(key.hmac_key.data(), bytes + key.name.size(), key.hmac_key.size());
    std::memcpy(key.aes_key.data(), bytes + key.name.size() + key.hmac_key.size(),
                EVP_CIPHER_key_length(EVP_aes_256_cbc()));
    ring->keys.push_back(key);
    OPENSSL_cleanse(&key, sizeof(key));
  }

  std::call_once(ring_index_once, [] {
    ring_ex_index = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, free_ticket_key_ring);
  });
  if (ring_ex_index < 0) {
    isolate->ThrowException(Exception::Error(
        String::NewFromUtf8Literal(isolate, "could not allocate OpenSSL session ticket state")));
    return;
  }

  auto* old_ring = static_cast<TicketKeyRing*>(SSL_CTX_get_ex_data(ssl_context, ring_ex_index));
  if (SSL_CTX_set_ex_data(ssl_context, ring_ex_index, ring.get()) != 1
      || SSL_CTX_set_tlsext_ticket_key_cb(ssl_context, ticket_key_callback) != 1) {
    if (SSL_CTX_get_ex_data(ssl_context, ring_ex_index) == ring.get()) {
      SSL_CTX_set_ex_data(ssl_context, ring_ex_index, old_ring);
    }
    isolate->ThrowException(Exception::Error(
        String::NewFromUtf8Literal(isolate, "could not install the session ticket key callback")));
    return;
  }

  ring.release();
  delete old_ring;
  args.GetReturnValue().Set(Boolean::New(isolate, true));
}

void get_original_destination(const FunctionCallbackInfo<Value>& args) {
  Isolate* isolate = args.GetIsolate();
  Local<Context> context = isolate->GetCurrentContext();
  if (args.Length() != 1 || !args[0]->IsInt32()) {
    throw_type_error(isolate, "getOriginalDestination requires a socket file descriptor");
    return;
  }

  const int file_descriptor = args[0]->Int32Value(context).FromMaybe(-1);
  if (file_descriptor < 0) {
    args.GetReturnValue().Set(v8::Null(isolate));
    return;
  }

#if defined(__linux__)
  char address[INET6_ADDRSTRLEN] = {};
  sockaddr_in ipv4{};
  socklen_t ipv4_length = sizeof(ipv4);
  if (getsockopt(file_descriptor, SOL_IP, SO_ORIGINAL_DST, &ipv4, &ipv4_length) == 0
      && ipv4.sin_family == AF_INET
      && inet_ntop(AF_INET, &ipv4.sin_addr, address, sizeof(address)) != nullptr) {
    Local<Object> result = Object::New(isolate);
    result->Set(context, String::NewFromUtf8Literal(isolate, "address"),
                String::NewFromUtf8(isolate, address).ToLocalChecked()).Check();
    result->Set(context, String::NewFromUtf8Literal(isolate, "port"),
                v8::Integer::New(isolate, ntohs(ipv4.sin_port))).Check();
    args.GetReturnValue().Set(result);
    return;
  }

  sockaddr_in6 ipv6{};
  socklen_t ipv6_length = sizeof(ipv6);
  if (getsockopt(file_descriptor, SOL_IPV6, IP6T_SO_ORIGINAL_DST, &ipv6, &ipv6_length) == 0
      && ipv6.sin6_family == AF_INET6
      && inet_ntop(AF_INET6, &ipv6.sin6_addr, address, sizeof(address)) != nullptr) {
    Local<Object> result = Object::New(isolate);
    result->Set(context, String::NewFromUtf8Literal(isolate, "address"),
                String::NewFromUtf8(isolate, address).ToLocalChecked()).Check();
    result->Set(context, String::NewFromUtf8Literal(isolate, "port"),
                v8::Integer::New(isolate, ntohs(ipv6.sin6_port))).Check();
    args.GetReturnValue().Set(result);
    return;
  }
#endif

  args.GetReturnValue().Set(v8::Null(isolate));
}

void initialize(Local<Object> exports, Local<Value>, Local<Context>, void*) {
  NODE_SET_METHOD(exports, "attach", attach_ticket_keys);
  NODE_SET_METHOD(exports, "getOriginalDestination", get_original_destination);
}

}

NODE_MODULE_CONTEXT_AWARE(NODE_GYP_MODULE_NAME, initialize)
