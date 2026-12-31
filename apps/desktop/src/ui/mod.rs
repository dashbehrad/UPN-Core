pub mod configs;
pub mod equal_row;
pub mod glass;
pub mod home;
pub mod nav;
pub mod settings;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Home,
    Configs,
    Settings,
}
