//! Протокольный слой баннеров: таблица приложений masscan, нормализаторы строк,
//! запись баннера, UDP-парсеры баннеров, стек TCP и каркас баннеров TCP. Без внешних зависимостей, без `unsafe`.
#![forbid(unsafe_code)]

pub mod app;
pub mod banner;
mod banner1;
pub mod base64;
pub mod http_request;
mod memcached_text;
pub mod normalize;
mod tcp;
pub mod udp;

pub use app::{app_from_name, app_id, app_name};
pub use banner::{BannerRecord, MAX_BANNER_BYTES};
pub use banner1::{
    HelloSet, SmackBenchmark, StreamAction, StreamResult, TcpBannerSettings, TlsHelloKind,
    TlsSettings, benchmark_smack, tcp_stack_factory,
};
#[doc(hidden)]
pub use banner1::{banner_stream, ntlmssp_stream, spnego_stream, tls_stream, x509_stream};
pub use http_request::{HttpRequestOptions, http_request};
pub use normalize::{normalize_json_string, normalize_string};
pub use tcp::TcpBannerStack;
#[doc(hidden)]
pub use tcp::connection_memory_floor;
pub use udp::{UdpContext, handle_udp, udp_banner_parser};
