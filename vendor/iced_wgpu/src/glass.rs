//! Liquid-glass compositing for the UPN desktop shell.
//!
//! This module hooks [`liquid_rust`] (the `liquid-rust` crate) into the `iced_wgpu`
//! compositor. Every frame the compositor renders, in order:
//!
//! 1. a procedural wallpaper into an offscreen content texture (the backdrop the glass
//!    refracts and blurs),
//! 2. the liquid-glass scene from `liquid_rust` onto the window surface, reading that
//!    backdrop,
//! 3. the regular iced interface on top of it, with a transparent clear.
//!
//! The application describes its glass surfaces as [`GlassSpec`]s while it lays out and
//! draws (see [`record`]); the compositor drains that registry, syncs the `liquid_rust`
//! [`Scene`] (frames, materials, shapes, containers) and animates it with its own clock.
//! Pointer presses can be fed to the scene with [`pointer_down`], [`pointer_move`] and
//! [`pointer_up`] so interactive glass reacts to the cursor.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

pub use liquid_rust::Spring;
use liquid_rust::{
    Color as LiquidColor, ContainerId, Frame, Glass as LiquidGlass, GlassId, Material,
    Rect as LiquidRect, Renderer as LiquidRenderer, Scene, Shape as LiquidShape, Vec2,
};

use crate::Renderer;
use crate::graphics::Viewport;

/// Format of the offscreen wallpaper (the glass backdrop). Always sRGB so the shader can
/// work in linear light; `liquid_rust` accepts it as content.
const WALLPAPER_FORMAT: wgpu::TextureFormat = wgpu::TextureFormat::Rgba8UnormSrgb;

/// How a glass surface is outlined, in logical points.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GlassShape {
    /// Rounded rectangle with the given corner radius.
    Rounded(f32),
    /// Fully rounded (pill / capsule) outline.
    Capsule,
}

/// Which `liquid_rust` material a glass surface uses.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GlassMaterial {
    /// Apple's `Glass.regular`: adaptive glass for bars, buttons, menus and anything
    /// that carries text.
    Regular,
    /// Apple's `Glass.clear`: maximally transparent.
    Clear,
    /// `Glass.clear` tuned for bars.
    ClearBar,
    /// Stained-glass tint; `a` is the tint strength (`0.0..=1.0`), the colour is sRGB.
    Tinted { r: f32, g: f32, b: f32, a: f32 },
}

impl GlassMaterial {
    /// A tint from an sRGB `0xRRGGBB` colour and a strength.
    pub const fn tint(rgb: u32, a: f32) -> Self {
        Self::Tinted {
            r: ((rgb >> 16) & 0xFF) as f32 / 255.0,
            g: ((rgb >> 8) & 0xFF) as f32 / 255.0,
            b: (rgb & 0xFF) as f32 / 255.0,
            a,
        }
    }

    fn to_liquid(self) -> Material {
        match self {
            Self::Regular => Material::regular(),
            Self::Clear => Material::clear(),
            Self::ClearBar => Material::clear_bar(),
            Self::Tinted { r, g, b, a } => Material::tinted(LiquidColor { r, g, b, a }),
        }
    }
}

/// One glass surface of the interface, in absolute logical points.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GlassSpec {
    /// Stable identifier; the same id keeps the same glass (and its animation state)
    /// across frames.
    pub id: u64,
    /// Left edge, in logical points from the window's left.
    pub x: f32,
    /// Top edge, in logical points from the window's top.
    pub y: f32,
    /// Width in logical points.
    pub width: f32,
    /// Height in logical points.
    pub height: f32,
    /// Outline.
    pub shape: GlassShape,
    /// Material.
    pub material: GlassMaterial,
    /// Whether the glass reacts to the pointer (press growth, drag).
    pub interactive: bool,
    /// Optional liquid container `(key, spacing)`; glass in the same container fuses
    /// when it comes within `spacing` points of its siblings.
    pub container: Option<(u64, f32)>,
    /// Stacking order; higher draws later (on top).
    pub z: i32,
    /// Keep the glass's animation state untouched (frame, shape, material) while still
    /// counting it as present. Used for glass that animates on its own, such as the
    /// droplet of a pressed button (`morph_from` / `shrink_into`).
    pub hold: bool,
    /// Spring to a moved/resized frame instead of snapping to it. Only for glass that
    /// travels on its own (the navigation pill); everything else follows the layout
    /// instantly so it never trails behind its content.
    pub animate: bool,
}

impl GlassSpec {
    /// A new regular glass surface with rounded corners of `radius` points.
    pub fn new(id: u64, x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            id,
            x,
            y,
            width,
            height,
            shape: GlassShape::Rounded(16.0),
            material: GlassMaterial::Regular,
            interactive: false,
            container: None,
            z: 0,
            hold: false,
            animate: false,
        }
    }

    /// Sets a rounded outline.
    pub fn rounded(mut self, radius: f32) -> Self {
        self.shape = GlassShape::Rounded(radius);
        self
    }

    /// Sets a capsule outline.
    pub fn capsule(mut self) -> Self {
        self.shape = GlassShape::Capsule;
        self
    }

    /// Sets the material.
    pub fn material(mut self, material: GlassMaterial) -> Self {
        self.material = material;
        self
    }

    /// Makes the glass react to the pointer.
    pub fn interactive(mut self) -> Self {
        self.interactive = true;
        self
    }

    /// Puts the glass in a liquid container.
    pub fn container(mut self, key: u64, spacing: f32) -> Self {
        self.container = Some((key, spacing));
        self
    }

    /// Sets the stacking order.
    pub fn z(mut self, z: i32) -> Self {
        self.z = z;
        self
    }

    /// Keeps the glass's animation state untouched while it stays on screen.
    pub fn hold(mut self) -> Self {
        self.hold = true;
        self
    }

    /// Springs to a moved frame instead of snapping to it.
    pub fn animate(mut self) -> Self {
        self.animate = true;
        self
    }
}

#[derive(Clone, Copy, Debug)]
enum PointerEvent {
    Down(f32, f32),
    Move(f32, f32),
    Up,
}

enum Command {
    /// A new glass grows out of an existing one: the droplet of a pressed button.
    Morph {
        source: u64,
        droplet: GlassSpec,
        spring: Spring,
    },
    /// A glass launches back into another one and is dropped when it lands.
    Shrink {
        droplet: u64,
        target: u64,
        spring: Spring,
    },
}

static SPECS: Mutex<Vec<GlassSpec>> = Mutex::new(Vec::new());
static POINTER: Mutex<Vec<PointerEvent>> = Mutex::new(Vec::new());
static COMMANDS: Mutex<Vec<Command>> = Mutex::new(Vec::new());
static ANIMATING: AtomicBool = AtomicBool::new(false);

/// Appends one line to the desktop log next to `upnd.log` (`%LOCALAPPDATA%\UPN\desktop.log`
/// on Windows, `$XDG_STATE_HOME/upn/desktop.log` or `~/.local/state/upn/desktop.log` elsewhere).
/// Used for startup diagnostics that would otherwise be lost in a release Windows build
/// (no console attached).
pub(crate) fn log_line(line: &str) {
    let path = {
        #[cfg(windows)]
        {
            std::env::var_os("LOCALAPPDATA").map(|base| {
                std::path::PathBuf::from(base)
                    .join("UPN")
                    .join("desktop.log")
            })
        }
        #[cfg(not(windows))]
        {
            std::env::var_os("XDG_STATE_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME")
                        .map(|home| std::path::PathBuf::from(home).join(".local").join("state"))
                })
                .map(|base| base.join("upn").join("desktop.log"))
        }
    };
    let Some(path) = path else {
        return;
    };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    use std::io::Write as _;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(file, "{line}");
    }
}

/// Records a glass surface for the next presented frame.
///
/// Call this while drawing (for instance from a widget's `draw` method, where
/// `layout.bounds()` gives the absolute position). Recording the same id again in the
/// same frame keeps the last spec. An id that is not recorded in a frame is removed from
/// the scene.
pub fn record(spec: GlassSpec) {
    if let Ok(mut specs) = SPECS.lock() {
        specs.push(spec);
    }
}

/// Whether the glass scene is still animating; drive a redraw timer while this is `true`.
pub fn is_animating() -> bool {
    ANIMATING.load(Ordering::Relaxed)
}

/// Feeds a pointer press at the given position (logical points, window coordinates).
pub fn pointer_down(x: f32, y: f32) {
    if let Ok(mut events) = POINTER.lock() {
        events.push(PointerEvent::Down(x, y));
    }
}

/// Feeds a pointer move at the given position (logical points, window coordinates).
pub fn pointer_move(x: f32, y: f32) {
    if let Ok(mut events) = POINTER.lock() {
        events.push(PointerEvent::Move(x, y));
    }
}

/// Feeds a pointer release.
pub fn pointer_up() {
    if let Ok(mut events) = POINTER.lock() {
        events.push(PointerEvent::Up);
    }
}

/// Grows a new glass `droplet` out of the glass `source` with a launched spring: it
/// starts as `source`'s current frame and outline and springs to `droplet`'s frame. The
/// droplet is then tracked under `droplet.id` like any other recorded glass (keep
/// recording it while it should stay on screen).
pub fn morph_from(source: u64, droplet: GlassSpec, spring: Spring) {
    // Keep the host's redraw timer alive until the scene has ticked the command.
    ANIMATING.store(true, Ordering::Relaxed);
    if let Ok(mut commands) = COMMANDS.lock() {
        commands.push(Command::Morph {
            source,
            droplet,
            spring,
        });
    }
}

/// Launches the glass `droplet` back into the glass `target` and drops it once it has
/// landed. Stop recording `droplet` when calling this.
pub fn shrink_into(droplet: u64, target: u64, spring: Spring) {
    // Keep the host's redraw timer alive until the scene has ticked the command.
    ANIMATING.store(true, Ordering::Relaxed);
    if let Ok(mut commands) = COMMANDS.lock() {
        commands.push(Command::Shrink {
            droplet,
            target,
            spring,
        });
    }
}

fn liquid_glass(spec: &GlassSpec) -> LiquidGlass {
    let shape = match spec.shape {
        GlassShape::Rounded(radius) => LiquidShape::Rounded(radius),
        GlassShape::Capsule => LiquidShape::Capsule,
    };

    let mut glass = LiquidGlass::new(LiquidRect::new(spec.x, spec.y, spec.width, spec.height))
        .shape(shape)
        .material(spec.material.to_liquid())
        .z(spec.z);

    if spec.interactive {
        glass = glass.interactive();
    }

    glass
}

/// State the compositor keeps for the liquid-glass scene of one window.
pub struct GlassState {
    scene: Scene,
    liquid: Option<LiquidRenderer>,
    ids: HashMap<u64, GlassId>,
    materials: HashMap<u64, GlassMaterial>,
    shapes: HashMap<u64, GlassShape>,
    containers: HashMap<u64, ContainerId>,
    spacings: HashMap<u64, f32>,
    wallpaper: Option<Wallpaper>,
    last: Option<Instant>,
    content_changed: bool,
}

impl GlassState {
    /// Creates an empty glass scene with a dark appearance.
    pub fn new() -> Self {
        let mut scene = Scene::new();
        scene.appearance.dark = true;
        scene.appearance.adapt_to_content = false;

        Self {
            scene,
            liquid: None,
            ids: HashMap::new(),
            materials: HashMap::new(),
            shapes: HashMap::new(),
            containers: HashMap::new(),
            spacings: HashMap::new(),
            wallpaper: None,
            last: None,
            content_changed: true,
        }
    }

    fn tick(&mut self) -> bool {
        let now = Instant::now();
        let dt = self
            .last
            .map(|last| now.saturating_duration_since(last).as_secs_f32())
            .unwrap_or(0.0)
            .clamp(0.0, 0.1);
        self.last = Some(now);

        let animating = self.scene.update(dt);
        ANIMATING.store(animating, Ordering::Relaxed);
        animating
    }

    fn drain_pointer(&mut self) {
        let events = POINTER
            .lock()
            .map(|mut queue| std::mem::take(&mut *queue))
            .unwrap_or_default();

        for event in events {
            match event {
                PointerEvent::Down(x, y) => {
                    self.scene.pointer_down(Vec2::new(x, y));
                }
                PointerEvent::Move(x, y) => {
                    self.scene.pointer_move(Vec2::new(x, y));
                }
                PointerEvent::Up => {
                    self.scene.pointer_up();
                }
            }
        }
    }

    fn drain_commands(&mut self) {
        let commands = COMMANDS
            .lock()
            .map(|mut commands| std::mem::take(&mut *commands))
            .unwrap_or_default();

        for command in commands {
            match command {
                Command::Morph {
                    source,
                    droplet,
                    spring,
                } => {
                    let Some(&source_glass) = self.ids.get(&source) else {
                        continue;
                    };

                    if let Some(existing) = self.ids.remove(&droplet.id) {
                        self.scene.remove(existing);
                    }

                    let glass = liquid_glass(&droplet);
                    let id = self.scene.morph_from(source_glass, glass, spring);
                    self.ids.insert(droplet.id, id);
                    self.materials.insert(droplet.id, droplet.material);
                    self.shapes.insert(droplet.id, droplet.shape);
                }
                Command::Shrink {
                    droplet,
                    target,
                    spring,
                } => {
                    let Some(&droplet_glass) = self.ids.get(&droplet) else {
                        continue;
                    };
                    let Some(&target_glass) = self.ids.get(&target) else {
                        continue;
                    };

                    self.scene.shrink_into(droplet_glass, target_glass, spring);
                    self.ids.remove(&droplet);
                    self.materials.remove(&droplet);
                    self.shapes.remove(&droplet);
                }
            }
        }
    }

    fn sync(&mut self) {
        let specs = SPECS
            .lock()
            .map(|mut specs| std::mem::take(&mut *specs))
            .unwrap_or_default();

        if specs.is_empty() {
            // Nothing was drawn this frame (for example a frame without a layout pass):
            // keep the scene as it is instead of tearing every glass down.
            return;
        }

        let mut latest: HashMap<u64, GlassSpec> = HashMap::with_capacity(specs.len());
        for spec in specs {
            latest.insert(spec.id, spec);
        }

        for spec in latest.values() {
            let Some((key, spacing)) = spec.container else {
                continue;
            };

            match self.containers.get(&key).copied() {
                Some(container) => {
                    if self.spacings.get(&key).copied() != Some(spacing) {
                        self.scene.set_container_spacing(container, spacing);
                        self.spacings.insert(key, spacing);
                    }
                }
                None => {
                    let container = self.scene.add_container(spacing, spec.z);
                    self.containers.insert(key, container);
                    self.spacings.insert(key, spacing);
                }
            }
        }

        for (&id, spec) in &latest {
            let rect = LiquidRect::new(spec.x, spec.y, spec.width, spec.height);
            let shape = match spec.shape {
                GlassShape::Rounded(radius) => LiquidShape::Rounded(radius),
                GlassShape::Capsule => LiquidShape::Capsule,
            };
            let material = spec.material.to_liquid();

            if let Some(&glass) = self.ids.get(&id) {
                if spec.hold {
                    // The glass animates itself (a morphing droplet); leave it alone.
                    continue;
                }

                if spec.animate {
                    self.scene.set_frame(glass, rect);
                } else {
                    // Layout jumps (a card appearing, a window resize) must not leave the
                    // glass trailing behind its own content.
                    self.scene.place(glass, rect);
                }

                if self.shapes.get(&id) != Some(&spec.shape) {
                    self.scene.set_shape(glass, shape);
                    self.shapes.insert(id, spec.shape);
                }

                if self.materials.get(&id) != Some(&spec.material) {
                    self.scene
                        .set_material_with(glass, material, Spring::new(0.45, 0.25));
                    self.materials.insert(id, spec.material);
                }
            } else {
                let mut glass = liquid_glass(spec);

                if let Some((key, _)) = spec.container {
                    if let Some(&container) = self.containers.get(&key) {
                        glass = glass.container(container);
                    }
                }

                let id_glass = self.scene.add(glass);
                self.ids.insert(id, id_glass);
                self.materials.insert(id, spec.material);
                self.shapes.insert(id, spec.shape);
            }
        }

        let stale: Vec<u64> = self
            .ids
            .keys()
            .copied()
            .filter(|id| !latest.contains_key(id))
            .collect();

        for id in stale {
            if let Some(glass) = self.ids.remove(&id) {
                self.scene.remove(glass);
            }

            self.materials.remove(&id);
            self.shapes.remove(&id);
        }
    }

    fn ensure_wallpaper(&mut self, device: &wgpu::Device, queue: &wgpu::Queue, size: (u32, u32)) {
        let resized = self
            .wallpaper
            .as_ref()
            .is_none_or(|wallpaper| wallpaper.size != size);

        if resized {
            self.wallpaper = Some(Wallpaper::new(device, queue, size));
            self.content_changed = true;
        }
    }

    /// Composites the wallpaper, the glass scene and the iced interface into `target`
    /// (the window surface view), then submits the work.
    pub(crate) fn present(
        &mut self,
        renderer: &mut Renderer,
        target: &wgpu::TextureView,
        format: wgpu::TextureFormat,
        viewport: &Viewport,
    ) {
        let physical = viewport.physical_size();

        if physical.width == 0 || physical.height == 0 {
            return;
        }

        let device = renderer.engine.device.clone();
        let queue = renderer.engine.queue.clone();

        if self.liquid.is_none() {
            self.liquid = Some(LiquidRenderer::new(&device, format));
        }

        self.drain_pointer();
        self.drain_commands();
        self.sync();
        self.tick();
        self.ensure_wallpaper(&device, &queue, (physical.width, physical.height));

        let content_changed = std::mem::take(&mut self.content_changed);
        let wallpaper = self.wallpaper.as_ref().expect("wallpaper was just ensured");

        let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("upn liquid glass encoder"),
        });

        wallpaper.draw(&mut encoder);

        if let Some(liquid) = self.liquid.as_mut() {
            liquid.render(
                &device,
                &queue,
                &mut encoder,
                &Frame {
                    content: &wallpaper.view,
                    target,
                    size: (physical.width, physical.height),
                    scale: viewport.scale_factor(),
                    content_changed,
                },
                &self.scene,
            );
        }

        let iced = renderer.draw(None, target, viewport);
        renderer.finish();
        queue.submit([encoder.finish(), iced.finish()]);
        renderer.recall();
    }

    /// Renders the wallpaper, the glass scene and the iced interface into an offscreen
    /// texture and returns its pixels as RGBA bytes, row by row, unpadded.
    pub(crate) fn screenshot(
        &mut self,
        renderer: &mut Renderer,
        viewport: &Viewport,
    ) -> Option<Vec<u8>> {
        let physical = viewport.physical_size();

        if physical.width == 0 || physical.height == 0 {
            return None;
        }

        let device = renderer.engine.device.clone();
        let queue = renderer.engine.queue.clone();
        let format = renderer.engine.format;

        if self.liquid.is_none() {
            self.liquid = Some(LiquidRenderer::new(&device, format));
        }

        self.drain_pointer();
        self.drain_commands();
        self.sync();
        self.tick();
        self.ensure_wallpaper(&device, &queue, (physical.width, physical.height));

        let content_changed = std::mem::take(&mut self.content_changed);
        let wallpaper = self.wallpaper.as_ref().expect("wallpaper was just ensured");

        let texture = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("upn liquid glass screenshot"),
            size: wgpu::Extent3d {
                width: physical.width,
                height: physical.height,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT
                | wgpu::TextureUsages::COPY_SRC
                | wgpu::TextureUsages::TEXTURE_BINDING,
            view_formats: &[],
        });
        let view = texture.create_view(&wgpu::TextureViewDescriptor::default());

        let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("upn liquid glass screenshot encoder"),
        });

        wallpaper.draw(&mut encoder);

        if let Some(liquid) = self.liquid.as_mut() {
            liquid.render(
                &device,
                &queue,
                &mut encoder,
                &Frame {
                    content: &wallpaper.view,
                    target: &view,
                    size: (physical.width, physical.height),
                    scale: viewport.scale_factor(),
                    content_changed,
                },
                &self.scene,
            );
        }

        let iced = renderer.draw(None, &view, viewport);
        renderer.finish();

        let readback = crate::color::convert(
            &device,
            &mut encoder,
            texture,
            if crate::graphics::color::GAMMA_CORRECTION {
                wgpu::TextureFormat::Rgba8UnormSrgb
            } else {
                wgpu::TextureFormat::Rgba8Unorm
            },
        );

        let unpadded_bytes_per_row = physical.width as usize * 4;
        let alignment = wgpu::COPY_BYTES_PER_ROW_ALIGNMENT as usize;
        let padding = (alignment - unpadded_bytes_per_row % alignment) % alignment;
        let padded_bytes_per_row = unpadded_bytes_per_row + padding;

        let output_buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("upn liquid glass screenshot buffer"),
            size: (padded_bytes_per_row * physical.height as usize) as u64,
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        encoder.copy_texture_to_buffer(
            readback.as_image_copy(),
            wgpu::TexelCopyBufferInfo {
                buffer: &output_buffer,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(padded_bytes_per_row as u32),
                    rows_per_image: None,
                },
            },
            wgpu::Extent3d {
                width: physical.width,
                height: physical.height,
                depth_or_array_layers: 1,
            },
        );

        let index = queue.submit([encoder.finish(), iced.finish()]);
        renderer.recall();

        let slice = output_buffer.slice(..);
        slice.map_async(wgpu::MapMode::Read, |_| {});
        let _ = device.poll(wgpu::PollType::Wait {
            submission_index: Some(index),
            timeout: None,
        });

        let mapped = slice.get_mapped_range().ok()?;
        let pixels = mapped
            .chunks(padded_bytes_per_row)
            .flat_map(|row| row[..unpadded_bytes_per_row].iter().copied())
            .collect();

        Some(pixels)
    }
}

impl Default for GlassState {
    fn default() -> Self {
        Self::new()
    }
}

/// The procedural wallpaper that sits behind the glass.
struct Wallpaper {
    pipeline: wgpu::RenderPipeline,
    bind_group: wgpu::BindGroup,
    _uniform: wgpu::Buffer,
    _texture: wgpu::Texture,
    view: wgpu::TextureView,
    size: (u32, u32),
}

impl Wallpaper {
    fn new(device: &wgpu::Device, queue: &wgpu::Queue, size: (u32, u32)) -> Self {
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("upn liquid glass wallpaper"),
            source: wgpu::ShaderSource::Wgsl(WALLPAPER.into()),
        });

        let uniform = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("upn liquid glass wallpaper globals"),
            size: 16,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let globals: [f32; 4] = [size.0 as f32, size.1 as f32, 0.0, 0.0];
        queue.write_buffer(&uniform, 0, bytemuck::cast_slice(&globals));

        let layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("upn liquid glass wallpaper layout"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::FRAGMENT,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: false,
                    min_binding_size: wgpu::BufferSize::new(16),
                },
                count: None,
            }],
        });

        let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("upn liquid glass wallpaper bind group"),
            layout: &layout,
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: uniform.as_entire_binding(),
            }],
        });

        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("upn liquid glass wallpaper pipeline layout"),
            bind_group_layouts: &[Some(&layout)],
            immediate_size: 0,
        });

        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("upn liquid glass wallpaper pipeline"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState {
                module: &shader,
                entry_point: Some("vs"),
                buffers: &[],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &shader,
                entry_point: Some("fs"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: WALLPAPER_FORMAT,
                    blend: Some(wgpu::BlendState::REPLACE),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            }),
            primitive: wgpu::PrimitiveState::default(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        let texture = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("upn liquid glass wallpaper texture"),
            size: wgpu::Extent3d {
                width: size.0.max(1),
                height: size.1.max(1),
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: WALLPAPER_FORMAT,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::TEXTURE_BINDING,
            view_formats: &[],
        });

        let view = texture.create_view(&wgpu::TextureViewDescriptor::default());

        Self {
            pipeline,
            bind_group,
            _uniform: uniform,
            _texture: texture,
            view,
            size,
        }
    }

    fn draw(&self, encoder: &mut wgpu::CommandEncoder) {
        let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
            label: Some("upn liquid glass wallpaper pass"),
            color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                view: &self.view,
                depth_slice: None,
                resolve_target: None,
                ops: wgpu::Operations {
                    load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                    store: wgpu::StoreOp::Store,
                },
            })],
            depth_stencil_attachment: None,
            timestamp_writes: None,
            occlusion_query_set: None,
            multiview_mask: None,
        });

        pass.set_pipeline(&self.pipeline);
        pass.set_bind_group(0, &self.bind_group, &[]);
        pass.draw(0..3, 0..1);
    }
}

/// A dark aurora wallpaper: deep navy base, cyan/violet/teal/rose glows, a diagonal
/// sheen, a vignette and a little grain. Rendered in linear light into an sRGB texture.
const WALLPAPER: &str = r#"
struct Globals {
    resolution: vec2<f32>,
    _pad: vec2<f32>,
};

@group(0) @binding(0) var<uniform> globals: Globals;

@vertex
fn vs(@builtin(vertex_index) index: u32) -> @builtin(position) vec4<f32> {
    var positions = array<vec2<f32>, 3>(
        vec2<f32>(-1.0, -1.0),
        vec2<f32>(3.0, -1.0),
        vec2<f32>(-1.0, 3.0),
    );
    return vec4<f32>(positions[index], 0.0, 1.0);
}

fn to_linear(c: vec3<f32>) -> vec3<f32> {
    return pow(c, vec3<f32>(2.2));
}

@fragment
fn fs(@builtin(position) frag: vec4<f32>) -> @location(0) vec4<f32> {
    let resolution = max(globals.resolution, vec2<f32>(1.0, 1.0));
    var uv = frag.xy / resolution;
    uv.y = 1.0 - uv.y;

    let aspect = resolution.x / resolution.y;
    let p = vec2<f32>((uv.x - 0.5) * aspect, uv.y - 0.5);

    // Base: deep navy, slightly lighter toward the top.
    var col = mix(
        to_linear(vec3<f32>(0.016, 0.020, 0.043)),
        to_linear(vec3<f32>(0.043, 0.047, 0.110)),
        smoothstep(0.0, 1.0, uv.y),
    );

    var glow_colors = array<vec3<f32>, 5>(
        to_linear(vec3<f32>(0.13, 0.83, 0.93)),  // cyan
        to_linear(vec3<f32>(0.49, 0.36, 0.98)),  // violet
        to_linear(vec3<f32>(0.08, 0.75, 0.66)),  // teal
        to_linear(vec3<f32>(0.96, 0.30, 0.50)),  // rose
        to_linear(vec3<f32>(0.16, 0.36, 0.96)),  // blue
    );
    var glow_centers = array<vec2<f32>, 5>(
        vec2<f32>(-0.46, 0.34),
        vec2<f32>(0.46, 0.40),
        vec2<f32>(0.34, -0.36),
        vec2<f32>(-0.38, -0.40),
        vec2<f32>(0.02, 0.02),
    );
    var glow_strength = array<f32, 5>(0.50, 0.52, 0.36, 0.30, 0.40);
    var glow_radius = array<f32, 5>(0.62, 0.68, 0.56, 0.48, 0.86);

    for (var i = 0; i < 5; i = i + 1) {
        let d = distance(p, glow_centers[i]) / glow_radius[i];
        let falloff = exp(-d * d * 2.4);
        col += glow_colors[i] * glow_strength[i] * falloff;
    }

    // Soft diagonal sheen across the top-left.
    let sheen = smoothstep(0.55, 0.0, abs(p.x * 0.62 + p.y * 0.78 - 0.10));
    col += to_linear(vec3<f32>(0.62, 0.82, 1.0)) * sheen * 0.05;

    // Vignette.
    let v = length(vec2<f32>(uv.x - 0.5, (uv.y - 0.5) * 0.85));
    col *= 1.0 - smoothstep(0.34, 0.92, v) * 0.72;

    // Grain / dither to keep the dark gradients from banding.
    let noise = fract(sin(dot(frag.xy, vec2<f32>(12.9898, 78.233))) * 43758.5453);
    col += vec3<f32>((noise - 0.5) * 0.006);

    return vec4<f32>(max(col, vec3<f32>(0.0)), 1.0);
}
"#;
