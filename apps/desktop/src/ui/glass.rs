//! App-side glue for the liquid-glass compositor.
//!
//! [`Glass`] is a thin wrapper widget: it lays out and draws its content exactly like
//! the content would, and on every draw it records the widget's absolute bounds as a
//! [`GlassSpec`] for the `iced_wgpu` compositor (`iced_wgpu::glass`). The compositor
//! renders those specs with `liquid-rust` behind the iced interface, so the widgets
//! themselves stay transparent.

use std::marker::PhantomData;
use std::sync::Mutex;

use iced::advanced::layout;
use iced::advanced::renderer;
use iced::advanced::widget::{tree, Operation, Tree, Widget};
use iced::advanced::{mouse, overlay, Shell};
use iced::event::Event;
use iced::{Element, Length, Rectangle, Size, Vector};
use iced_wgpu::glass::GlassSpec;

pub use iced_wgpu::glass::GlassMaterial;

/// Glass surface ids. Stable across frames so the compositor keeps their animation
/// state (a moving glass springs to its new frame instead of popping).
pub mod id {
    pub const NAV_BAR: u64 = 1;
    pub const NAV_PILL: u64 = 2;

    pub const HERO: u64 = 10;
    pub const CONNECT: u64 = 11;
    pub const CONNECT_DROPLET: u64 = 12;
    pub const PROFILE_CARD: u64 = 13;
    pub const METRICS_CARD: u64 = 14;
    pub const BANNER: u64 = 15;
    pub const ERROR_CARD: u64 = 16;

    pub const IMPORT_CARD: u64 = 20;
    pub const PROFILES_PANEL: u64 = 21;

    pub const SETTINGS_PANEL: u64 = 30;
}

static BOUNDS: Mutex<Vec<(u64, Rectangle)>> = Mutex::new(Vec::new());
static POINTER: Mutex<(f32, f32)> = Mutex::new((0.0, 0.0));

/// Remembers the last known cursor position (logical points, window coordinates).
pub fn set_pointer(x: f32, y: f32) {
    if let Ok(mut pointer) = POINTER.lock() {
        *pointer = (x, y);
    }
}

/// Last known cursor position.
pub fn pointer() -> (f32, f32) {
    POINTER.lock().map(|pointer| *pointer).unwrap_or((0.0, 0.0))
}

/// Last drawn bounds of the glass with the given id, in logical points.
pub fn bounds(id: u64) -> Option<Rectangle> {
    BOUNDS.lock().ok().and_then(|bounds| {
        bounds
            .iter()
            .rev()
            .find(|(key, _)| *key == id)
            .map(|(_, rect)| *rect)
    })
}

fn store_bounds(id: u64, rect: Rectangle) {
    if let Ok(mut bounds) = BOUNDS.lock() {
        bounds.retain(|(key, _)| *key != id);
        bounds.push((id, rect));
    }
}

/// Wraps `content` in a liquid-glass surface.
pub struct Glass<'a, W, Message> {
    content: W,
    spec: GlassSpec,
    _lifetime: PhantomData<&'a ()>,
    _message: PhantomData<fn(Message)>,
}

impl<'a, W, Message> Glass<'a, W, Message> {
    /// Creates a glass surface around `content`. Its geometry is taken from the
    /// widget's layout at draw time.
    pub fn new(content: W, id: u64) -> Self {
        Self {
            content,
            spec: GlassSpec::new(id, 0.0, 0.0, 0.0, 0.0),
            _lifetime: PhantomData,
            _message: PhantomData,
        }
    }

    /// Rounded outline with the given corner radius.
    pub fn rounded(mut self, radius: f32) -> Self {
        self.spec = self.spec.rounded(radius);
        self
    }

    /// Capsule outline.
    pub fn capsule(mut self) -> Self {
        self.spec = self.spec.capsule();
        self
    }

    /// Material of the glass.
    pub fn material(mut self, material: GlassMaterial) -> Self {
        self.spec = self.spec.material(material);
        self
    }

    /// Lets the glass react to the pointer (press growth, drag).
    pub fn interactive(mut self) -> Self {
        self.spec = self.spec.interactive();
        self
    }

    /// Puts the glass in a liquid container (siblings fuse when close).
    pub fn container(mut self, key: u64, spacing: f32) -> Self {
        self.spec = self.spec.container(key, spacing);
        self
    }

    /// Stacking order; higher draws on top.
    pub fn z(mut self, z: i32) -> Self {
        self.spec = self.spec.z(z);
        self
    }

    /// Springs to a moved frame instead of snapping to it (for glass that travels on
    /// its own, like the navigation pill).
    pub fn animate(mut self) -> Self {
        self.spec = self.spec.animate();
        self
    }

    /// Leaves the glass's animation state untouched while it stays on screen.
    pub fn hold(mut self) -> Self {
        self.spec = self.spec.hold();
        self
    }
}

impl<W, Message> iced::advanced::widget::Meta for Glass<'_, W, Message> {}

impl<'a, W, Message> Widget<Message, iced::Theme, iced::Renderer> for Glass<'a, W, Message>
where
    W: Widget<Message, iced::Theme, iced::Renderer>,
    Message: 'a,
{
    fn tag(&self) -> tree::Tag {
        self.content.tag()
    }

    fn state(&self) -> tree::State {
        self.content.state()
    }

    fn diff(&mut self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_mut(&mut self.content));
    }

    fn size(&self) -> Size<Length> {
        self.content.size()
    }

    fn layout(&mut self, tree: &mut Tree, renderer: &iced::Renderer, limits: &layout::Limits) {
        self.content.layout(&mut tree.children[0], renderer, limits);
        tree.size = tree.children[0].size;
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        theme: &iced::Theme,
        style: &renderer::Style,
        layout: layout::Layout,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();

        if bounds.width > 0.0 && bounds.height > 0.0 {
            let mut spec = self.spec;
            spec.x = bounds.x;
            spec.y = bounds.y;
            spec.width = bounds.width;
            spec.height = bounds.height;

            iced_wgpu::glass::record(spec);
            store_bounds(spec.id, bounds);
        }

        let (layout, tree) = layout.iter(&tree.children).next().unwrap();
        self.content
            .draw(tree, renderer, theme, style, layout, cursor, viewport);
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: layout::Layout,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
        operation: &mut dyn Operation,
    ) {
        let (layout, tree) = layout.iter_mut(&mut tree.children).next().unwrap();
        self.content
            .operate(tree, layout, viewport, renderer, operation);
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: layout::Layout,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        let (layout, tree) = layout.iter_mut(&mut tree.children).next().unwrap();
        self.content
            .update(tree, event, layout, cursor, renderer, shell, viewport);
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: layout::Layout,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        let (layout, tree) = layout.iter(&tree.children).next().unwrap();
        self.content
            .mouse_interaction(tree, layout, cursor, viewport, renderer)
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: layout::Layout,
        renderer: &iced::Renderer,
        viewport: &Rectangle,
        translation: Vector,
        window: Size,
    ) -> Vec<overlay::Element<'b, Message, iced::Theme, iced::Renderer>> {
        let (layout, tree) = layout.iter_mut(&mut tree.children).next().unwrap();
        self.content
            .overlay(tree, layout, renderer, viewport, translation, window)
    }
}

impl<'a, W, Message> From<Glass<'a, W, Message>> for Element<'a, Message>
where
    Message: 'a,
    W: Widget<Message, iced::Theme, iced::Renderer> + 'a,
{
    fn from(glass: Glass<'a, W, Message>) -> Element<'a, Message> {
        glass._boxed()
    }
}
