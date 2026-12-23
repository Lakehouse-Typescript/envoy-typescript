#include <node.h>
#include <node_buffer.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

#if defined(__linux__)
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6/ip6_tables.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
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

std::string string_value(Isolate* isolate, Local<Value> value) {
  v8::String::Utf8Value utf8(isolate, value);
  if (*utf8 == nullptr) return {};
  return std::string(*utf8, static_cast<size_t>(utf8.length()));
}

int udp_address_family(Isolate* isolate, Local<Value> value) {
  if (!value->IsString()) return -1;
  const std::string family = string_value(isolate, value);
  if (family == "udp4") return 4;
  if (family == "udp6") return 6;
  return -1;
}

bool enable_transparent_udp_socket(int file_descriptor, int family) {
#if defined(__linux__)
  const int enabled = 1;
  if (family == 4) {
#ifdef IP_TRANSPARENT
    return setsockopt(file_descriptor, IPPROTO_IP, IP_TRANSPARENT, &enabled, sizeof(enabled)) == 0;
#else
    errno = EOPNOTSUPP;
    return false;
#endif
  }
  if (family == 6) {
#ifdef IPV6_TRANSPARENT
    return setsockopt(file_descriptor, IPPROTO_IPV6, IPV6_TRANSPARENT, &enabled, sizeof(enabled)) == 0;
#else
    errno = EOPNOTSUPP;
    return false;
#endif
  }
#else
  static_cast<void>(file_descriptor);
  static_cast<void>(family);
  errno = EOPNOTSUPP;
#endif
  return false;
}

void supports_transparent_udp_source(const FunctionCallbackInfo<Value>& args) {
  Isolate* isolate = args.GetIsolate();
  if (args.Length() != 1) {
    throw_type_error(isolate, "supportsTransparentUdpSource requires an address family");
    return;
  }
  const int family = udp_address_family(isolate, args[0]);
  if (family == -1) {
    throw_type_error(isolate, "the transparent UDP address family must be udp4 or udp6");
    return;
  }

#if defined(__linux__)
  const int socket_family = family == 4 ? AF_INET : AF_INET6;
  const int file_descriptor = socket(socket_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (file_descriptor < 0) {
    args.GetReturnValue().Set(Boolean::New(isolate, false));
    return;
  }
  const bool supported = enable_transparent_udp_socket(file_descriptor, family);
  close(file_descriptor);
  args.GetReturnValue().Set(Boolean::New(isolate, supported));
#else
  args.GetReturnValue().Set(Boolean::New(isolate, false));
#endif
}

void create_transparent_udp_socket(const FunctionCallbackInfo<Value>& args) {
  Isolate* isolate = args.GetIsolate();
  if (args.Length() != 1) {
    throw_type_error(isolate, "createTransparentUdpSocket requires an address family");
    return;
  }
  const int family = udp_address_family(isolate, args[0]);
  if (family == -1) {
    throw_type_error(isolate, "the transparent UDP address family must be udp4 or udp6");
    return;
  }

#if defined(__linux__)
  const int socket_family = family == 4 ? AF_INET : AF_INET6;
  const int file_descriptor = socket(socket_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (file_descriptor < 0) {
    const std::string message = std::string("could not create transparent UDP socket: ") + strerror(errno);
    isolate->ThrowException(Exception::Error(
        String::NewFromUtf8(isolate, message.c_str()).ToLocalChecked()));
    return;
  }
  if (!enable_transparent_udp_socket(file_descriptor, family)) {
    const int socket_error = errno;
    close(file_descriptor);
    const std::string message = std::string("could not enable transparent UDP source binding: ")
        + strerror(socket_error);
    isolate->ThrowException(Exception::Error(
        String::NewFromUtf8(isolate, message.c_str()).ToLocalChecked()));
    return;
  }

  int bind_result = -1;
  if (family == 4) {
    sockaddr_in local_address{};
    local_address.sin_family = AF_INET;
    local_address.sin_addr.s_addr = htonl(INADDR_ANY);
    local_address.sin_port = 0;
    bind_result = bind(file_descriptor, reinterpret_cast<const sockaddr*>(&local_address), sizeof(local_address));
  } else {
    sockaddr_in6 local_address{};
    local_address.sin6_family = AF_INET6;
    local_address.sin6_addr = in6addr_any;
    local_address.sin6_port = 0;
    bind_result = bind(file_descriptor, reinterpret_cast<const sockaddr*>(&local_address), sizeof(local_address));
  }
  if (bind_result != 0) {
    const int socket_error = errno;
    close(file_descriptor);
    const std::string message = std::string("could not bind transparent UDP socket: ") + strerror(socket_error);
    isolate->ThrowException(Exception::Error(
        String::NewFromUtf8(isolate, message.c_str()).ToLocalChecked()));
    return;
  }
  args.GetReturnValue().Set(v8::Integer::New(isolate, file_descriptor));
#else
  isolate->ThrowException(Exception::Error(
      String::NewFromUtf8Literal(isolate, "transparent UDP source binding requires Linux support")));
#endif
}

#if defined(__linux__)
bool parse_ipv6_address(const std::string& value, in6_addr& address, uint32_t& scope_id) {
  const size_t scope_separator = value.find('%');
  const std::string address_text = value.substr(0, scope_separator);
  if (inet_pton(AF_INET6, address_text.c_str(), &address) != 1) return false;
  if (scope_separator == std::string::npos) return true;

  const std::string scope = value.substr(scope_separator + 1);
  if (scope.empty()) return false;
  char* end = nullptr;
  errno = 0;
  const unsigned long numeric_scope = strtoul(scope.c_str(), &end, 10);
  if (errno == 0 && end != scope.c_str() && *end == '\0' && numeric_scope <= UINT32_MAX) {
    scope_id = static_cast<uint32_t>(numeric_scope);
    return true;
  }
  scope_id = if_nametoindex(scope.c_str());
  return scope_id != 0;
}

void send_udp_datagram_with_source(const FunctionCallbackInfo<Value>& args) {
  Isolate* isolate = args.GetIsolate();
  Local<Context> context = isolate->GetCurrentContext();
  if (args.Length() != 5 || !args[0]->IsInt32() || !node::Buffer::HasInstance(args[1])
      || !args[2]->IsString() || !args[3]->IsUint32() || !args[4]->IsString()) {
    throw_type_error(isolate,
        "sendUdpDatagramWithSource requires a file descriptor, buffer, destination IP, port, and source IP");
    return;
  }
  const int file_descriptor = args[0]->Int32Value(context).FromMaybe(-1);
  const uint32_t port = args[3]->Uint32Value(context).FromMaybe(0);
  if (file_descriptor < 0 || port > 65'535) {
    isolate->ThrowException(Exception::RangeError(
        String::NewFromUtf8Literal(isolate, "transparent UDP datagram destination is out of range")));
    return;
  }
  const std::string destination_text = string_value(isolate, args[2]);
  const std::string source_text = string_value(isolate, args[4]);
  const auto* payload = reinterpret_cast<const char*>(node::Buffer::Data(args[1]));
  const size_t payload_length = node::Buffer::Length(args[1]);
  iovec payload_slice{};
  payload_slice.iov_base = const_cast<char*>(payload);
  payload_slice.iov_len = payload_length;
  msghdr message{};
  message.msg_iov = &payload_slice;
  message.msg_iovlen = 1;

  sockaddr_storage destination{};
  socklen_t destination_length = 0;
  char control[CMSG_SPACE(sizeof(in6_pktinfo))] = {};
  message.msg_control = control;
  message.msg_controllen = sizeof(control);
  cmsghdr* control_header = CMSG_FIRSTHDR(&message);

  in_addr destination_v4{};
  in_addr source_v4{};
  in6_addr destination_v6{};
  in6_addr source_v6{};
  uint32_t destination_scope_id = 0;
  uint32_t source_scope_id = 0;
  const bool valid_v4 = inet_pton(AF_INET, destination_text.c_str(), &destination_v4) == 1
      && inet_pton(AF_INET, source_text.c_str(), &source_v4) == 1;
  const bool valid_v6 = parse_ipv6_address(destination_text, destination_v6, destination_scope_id)
      && parse_ipv6_address(source_text, source_v6, source_scope_id);
  if (valid_v4) {
    auto* address = reinterpret_cast<sockaddr_in*>(&destination);
    address->sin_family = AF_INET;
    address->sin_port = htons(static_cast<uint16_t>(port));
    address->sin_addr = destination_v4;
    destination_length = sizeof(*address);
    if (control_header == nullptr) {
      isolate->ThrowException(Exception::Error(
          String::NewFromUtf8Literal(isolate, "transparent UDP control buffer is unavailable")));
      return;
    }
    message.msg_controllen = CMSG_SPACE(sizeof(in_pktinfo));
    control_header->cmsg_level = IPPROTO_IP;
    control_header->cmsg_type = IP_PKTINFO;
    control_header->cmsg_len = CMSG_LEN(sizeof(in_pktinfo));
    in_pktinfo packet_info{};
    packet_info.ipi_spec_dst = source_v4;
    std::memcpy(CMSG_DATA(control_header), &packet_info, sizeof(packet_info));
  } else if (valid_v6) {
    auto* address = reinterpret_cast<sockaddr_in6*>(&destination);
    address->sin6_family = AF_INET6;
    address->sin6_port = htons(static_cast<uint16_t>(port));
    address->sin6_addr = destination_v6;
    address->sin6_scope_id = destination_scope_id;
    destination_length = sizeof(*address);
    if (control_header == nullptr) {
      isolate->ThrowException(Exception::Error(
          String::NewFromUtf8Literal(isolate, "transparent UDP control buffer is unavailable")));
      return;
    }
    control_header->cmsg_level = IPPROTO_IPV6;
    control_header->cmsg_type = IPV6_PKTINFO;
    control_header->cmsg_len = CMSG_LEN(sizeof(in6_pktinfo));
    in6_pktinfo packet_info{};
    packet_info.ipi6_addr = source_v6;
    packet_info.ipi6_ifindex = 0;
    std::memcpy(CMSG_DATA(control_header), &packet_info, sizeof(packet_info));
  } else {
    isolate->ThrowException(Exception::TypeError(
        String::NewFromUtf8Literal(isolate,
            "transparent UDP source and destination IP addresses must have the same family")));
    return;
  }
  message.msg_name = &destination;
  message.msg_namelen = destination_length;

  const ssize_t sent = sendmsg(file_descriptor, &message, MSG_DONTWAIT);
  if (sent < 0) {
    const std::string error_message = std::string("transparent UDP sendmsg failed: ") + strerror(errno);
    isolate->ThrowException(Exception::Error(
        String::NewFromUtf8(isolate, error_message.c_str()).ToLocalChecked()));
    return;
  }
  args.GetReturnValue().Set(v8::Integer::New(isolate, static_cast<int>(sent)));
}
#endif

void initialize(Local<Object> exports, Local<Value>, Local<Context>, void*) {
  NODE_SET_METHOD(exports, "attach", attach_ticket_keys);
  NODE_SET_METHOD(exports, "getOriginalDestination", get_original_destination);
  NODE_SET_METHOD(exports, "supportsTransparentUdpSource", supports_transparent_udp_source);
  NODE_SET_METHOD(exports, "createTransparentUdpSocket", create_transparent_udp_socket);
#if defined(__linux__)
  NODE_SET_METHOD(exports, "sendUdpDatagramWithSource", send_udp_datagram_with_source);
#endif
}

}

NODE_MODULE_CONTEXT_AWARE(NODE_GYP_MODULE_NAME, initialize)
