pub mod configs;
pub mod home;
pub mod nav;
pub mod settings;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Home,
    Configs,
    Settings,
}
