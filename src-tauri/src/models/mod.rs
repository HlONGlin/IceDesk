pub mod backup;
pub mod routing;
pub mod server;
pub mod settings;

pub use routing::*;
pub use server::*;
pub use settings::*;

pub const TEST_URL: &str = "https://www.google.com/generate_204";

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}
