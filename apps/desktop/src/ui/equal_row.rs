//! A two-column row whose children always get the same height.
//!
//! iced's `Row` aligns children on the cross axis but never stretches them, so two
//! side-by-side cards with different amounts of content end up with different
//! bottoms. `EqualHeightRow` measures both children at half the available width,
//! takes the taller one, and then lays both out again with that height as a fixed
//! constraint. Children that fill their height (`Length::Fill`) therefore stretch to
//! the same bottom edge, and the glass surfaces behind them match.
use iced::advanced::layout::{self, Layout, Limits};
use iced::advanced::widget::{tree, Operation, Tree, Widget};
use iced::advanced::{mouse, overlay, renderer, Shell};
use iced::event::Event;
use iced::{Element, Length, Rectangle, Size, Vector};
/// State kept per row: the tallest intrinsic height seen at the current width.
#[derive(Debug, Default)]
pub struct State {
    pub height: f32,
}
/// Lays out its two children side by side, both at the height of the taller one.
pub struct EqualHeightRow<'a, Message> {
    children: Vec<Element<'a, Message>>,
    spacing: f32,
}
impl<'a, Message> EqualHeightRow<'a, Message> {
    pub fn new(
        left: impl Into<Element<'a, Message>>,
        right: impl Into<Element<'a, Message>>,
    ) -> Self {
        Self {
            children: vec![left.into(), right.into()],
            spacing: 0.0,
        }
    }
    /// Horizontal space between the two columns.
    pub fn spacing(mut self, spacing: f32) -> Self {
        self.spacing = spacing;
        self
    }
}
impl<Message> iced::advanced::widget::Meta for EqualHeightRow<'_, Message> {}
impl<'a, Message> Widget<Message, iced::Theme, iced::Renderer> for EqualHeightRow<'a, Message>
where
    Message: 'a,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }
    fn state(&self) -> tree::State {
        tree::State::new(State::default())
    }
    fn diff(&mut self, tree: &mut Tree) {
        tree.diff_children(&mut self.children);
    }
    fn size(&self) -> Size<Length> {
        Size {
            width: Length::Fill,
            height: Length::Shrink,
        }
    }
    fn layout(&mut self, tree: &mut Tree, renderer: &iced::Renderer, limits: &layout::Limits) {
        let max = limits.max;
        let column_width = ((max.width - self.spacing) / 2.0).max(0.0);
        // First pass: measure intrinsic height. Height compression makes a
        // `Length::Fill` height resolve to the content's own height instead of
        // stretching to the page.
        let column_limits = Limits::with_flags(
            Size::new(column_width, 0.0),
            Size::new(column_width, max.height),
            Size::new(false, true),
            Size::new(false, false),
        );
        self.children[0].layout(&mut tree.children[0], renderer, &column_limits);
        self.children[1].layout(&mut tree.children[1], renderer, &column_limits);
        let height = tree.children[0]
            .size
            .height
            .max(tree.children[1].size.height);
        // Re-lay both children with the shared height as a fixed constraint so a
        // `Length::Fill` height (and the glass around it) resolves to the same value.
        let fixed = Limits::new(
            Size::new(column_width, height),
            Size::new(column_width, height),
        );
        self.children[0].layout(&mut tree.children[0], renderer, &fixed);
        self.children[1].layout(&mut tree.children[1], renderer, &fixed);
        let height = height
            .max(tree.children[0].size.height)
            .max(tree.children[1].size.height);
        tree.children[0].translation = Vector::new(0.0, 0.0);
        tree.children[1].translation = Vector::new(column_width + self.spacing, 0.0);
        tree.size = limits.resolve(Length::Fill, Length::Shrink, Size::new(max.width, height));
        tree.state.downcast_mut::<State>().height = height;
    }
    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
        operation: &mut dyn Operation,
    ) {
        operation.container(None, layout.bounds(), viewport);
        operation.traverse(&mut |operation| {
            self.children
                .iter_mut()
                .zip(layout.iter_mut(&mut tree.children))
                .for_each(|(child, (layout, tree))| {
                    child.operate(tree, layout, viewport, renderer, operation);
                });
        });
    }
    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        for (child, (layout, tree)) in self
            .children
            .iter_mut()
            .zip(layout.iter_mut(&mut tree.children))
        {
            child.update(tree, event, layout, cursor, renderer, shell, viewport);
        }
    }
    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        self.children
            .iter()
            .zip(layout.iter(&tree.children))
            .map(|(child, (layout, tree))| {
                child.mouse_interaction(tree, layout, cursor, viewport, renderer)
            })
            .max()
            .unwrap_or_default()
    }
    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        theme: &iced::Theme,
        style: &renderer::Style,
        layout: Layout,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        for (child, (layout, tree)) in self.children.iter().zip(layout.iter(&tree.children)) {
            child.draw(tree, renderer, theme, style, layout, cursor, viewport);
        }
    }
    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout,
        renderer: &iced::Renderer,
        viewport: &Rectangle,
        translation: Vector,
        window: Size,
    ) -> Vec<overlay::Element<'b, Message, iced::Theme, iced::Renderer>> {
        overlay::from_children(
            &mut self.children,
            tree,
            layout,
            renderer,
            viewport,
            translation,
            window,
        )
    }
}
impl<'a, Message> From<EqualHeightRow<'a, Message>> for Element<'a, Message>
where
    Message: 'a,
{
    fn from(row: EqualHeightRow<'a, Message>) -> Element<'a, Message> {
        row._boxed()
    }
}
