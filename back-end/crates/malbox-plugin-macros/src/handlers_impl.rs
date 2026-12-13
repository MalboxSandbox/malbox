//! `#[malbox::handlers]` — scans an impl block for tagged methods and
//! generates the plugin trait impls and `fn main`.
//!
//! Whether the plugin is a host or a guest plugin comes from `plugin.toml`'s
//! `[plugin] type`; the matching `malbox-plugin-sdk` cargo feature
//! (forwarded to this crate) must be enabled.

use proc_macro2::{Span, TokenStream};
use quote::{ToTokens, quote, quote_spanned};
use syn::{self, ImplItem, ItemImpl};

use crate::manifest_codegen;
use crate::metadata::PluginKind;

/// Variants `#[malbox::on_event(...)]` accepts, with what a handler's third
/// parameter receives.
const EVENT_VARIANTS: &[(&str, Payload)] = &[
    ("TaskCreated", Payload::Field("task_id")),
    ("TaskStarting", Payload::Field("task_id")),
    ("TaskCompleted", Payload::Field("task_id")),
    ("TaskFailed", Payload::Field("task_id")),
    ("TaskCanceled", Payload::Field("task_id")),
    ("PluginStarted", Payload::Field("plugin_id")),
    ("PluginStopped", Payload::Field("plugin_id")),
    ("ConfigReloaded", Payload::None),
    ("DetonationStarted", Payload::None),
    ("SampleCreated", Payload::Ref),
    ("ProcessExited", Payload::Ref),
    ("Reboot", Payload::Copy),
    ("DetonationStopped", Payload::Ref),
    ("Custom", Payload::Ref),
];

/// How an event variant's payload reaches a handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Payload {
    /// The variant carries nothing.
    None,
    /// A struct variant with one `i32` field of this name, passed by value.
    Field(&'static str),
    /// A tuple variant whose payload is passed by reference.
    Ref,
    /// A tuple variant whose `Copy` payload is passed by value.
    Copy,
}

/// A method tagged with a single-use marker.
struct Marked {
    method: syn::Ident,
    /// Parameters besides `self`.
    params: usize,
    /// Whether the method declares a return type.
    returns: bool,
    /// For error spans.
    span: Span,
}

/// One `#[malbox::on_event(...)]` handler.
struct EventHandler {
    method: syn::Ident,
    params: usize,
    returns: bool,
    /// Span of the handler's signature, for errors in the generated call.
    span: Span,
    /// For `Custom`: required kind and source.
    kind: Option<syn::LitStr>,
    source: Option<syn::LitStr>,
}

/// Handler methods discovered while scanning an `impl` block.
#[derive(Default)]
struct Found {
    on_start: Option<Marked>,
    on_start_config: Option<syn::Type>,
    on_stop: Option<Marked>,
    health_check: Option<Marked>,
    analyze_artifact: Option<Marked>,
    run_detonation: Option<Marked>,
    create_process: Option<Marked>,
    resume_process: Option<Marked>,
    /// Handlers by variant, variants in order of first appearance.
    events: Vec<(String, Vec<EventHandler>)>,
}

/// Parsed arguments of `#[on_event(Variant, kind = "...", source = "...")]`.
struct EventAttrArgs {
    variant: syn::Ident,
    kind: Option<syn::LitStr>,
    source: Option<syn::LitStr>,
}

impl syn::parse::Parse for EventAttrArgs {
    fn parse(input: syn::parse::ParseStream<'_>) -> syn::Result<Self> {
        let variant: syn::Ident = input.parse()?;
        let mut args = EventAttrArgs {
            variant,
            kind: None,
            source: None,
        };
        while !input.is_empty() {
            input.parse::<syn::Token![,]>()?;
            if input.is_empty() {
                break;
            }
            let key: syn::Ident = input.parse()?;
            input.parse::<syn::Token![=]>()?;
            let value: syn::LitStr = input.parse()?;
            let slot = match key.to_string().as_str() {
                "kind" => &mut args.kind,
                "source" => &mut args.source,
                _ => {
                    return Err(syn::Error::new_spanned(
                        key,
                        "expected `kind = \"...\"` or `source = \"...\"`",
                    ));
                }
            };
            if slot.replace(value).is_some() {
                return Err(syn::Error::new_spanned(key, "duplicate filter"));
            }
        }
        if args.variant != "Custom" && (args.kind.is_some() || args.source.is_some()) {
            return Err(syn::Error::new_spanned(
                &args.variant,
                "kind/source filters only apply to Custom",
            ));
        }
        Ok(args)
    }
}

/// Check whether an attribute matches a handler name.
///
/// Matches on the last path segment, so bare `#[on_event]`,
/// `#[malbox::on_event]` and `#[malbox_plugin_sdk::on_event]` all count.
fn is_handler_attr(attr: &syn::Attribute, name: &str) -> bool {
    attr.path().segments.last().is_some_and(|s| s.ident == name)
}

/// Whether an attribute is any handler marker.
fn is_any_marker(attr: &syn::Attribute) -> bool {
    is_handler_attr(attr, "on_event")
        || SINGLE_MARKERS
            .iter()
            .any(|(marker, _, _)| is_handler_attr(attr, marker))
}

/// Types of the parameters besides `self`.
fn param_types(method: &syn::ImplItemFn) -> Vec<&syn::Type> {
    method
        .sig
        .inputs
        .iter()
        .filter_map(|arg| match arg {
            syn::FnArg::Typed(pat_type) => Some(&*pat_type.ty),
            syn::FnArg::Receiver(_) => None,
        })
        .collect()
}

fn marked(method: &syn::ImplItemFn) -> Marked {
    Marked {
        method: method.sig.ident.clone(),
        params: param_types(method).len(),
        returns: !matches!(method.sig.output, syn::ReturnType::Default),
        span: syn::spanned::Spanned::span(&method.sig),
    }
}

/// Markers allowed at most once, with the parameters (besides `self`) each
/// accepts and whether only host plugins have it.
const SINGLE_MARKERS: &[(&str, &[usize], bool)] = &[
    ("on_start", &[0, 1], false),
    ("on_stop", &[0], false),
    ("health_check", &[0], false),
    ("analyze_artifact", &[1], true),
    ("run_detonation", &[2], true),
    ("create_process", &[2], false),
    ("resume_process", &[2], false),
];

impl Found {
    fn slot(&mut self, marker: &str) -> &mut Option<Marked> {
        match marker {
            "on_start" => &mut self.on_start,
            "on_stop" => &mut self.on_stop,
            "health_check" => &mut self.health_check,
            "analyze_artifact" => &mut self.analyze_artifact,
            "run_detonation" => &mut self.run_detonation,
            "create_process" => &mut self.create_process,
            "resume_process" => &mut self.resume_process,
            _ => unreachable!("{marker} is not in SINGLE_MARKERS"),
        }
    }

    fn add_event(&mut self, variant: String, handler: EventHandler) {
        match self.events.iter_mut().find(|(v, _)| *v == variant) {
            Some((_, handlers)) => handlers.push(handler),
            None => self.events.push((variant, vec![handler])),
        }
    }
}

/// Fail unless the SDK feature matching `kind` is enabled.
///
/// Only the matching feature is required: cargo unifies features across a
/// workspace, so a crate building both host and guest plugins sees both.
fn require_feature(kind: PluginKind, input: &syn::Type) -> syn::Result<()> {
    let (enabled, name) = match kind {
        PluginKind::Host => (cfg!(feature = "host"), "host"),
        PluginKind::Guest => (cfg!(feature = "guest"), "guest"),
    };
    if enabled {
        return Ok(());
    }
    Err(syn::Error::new_spanned(
        input,
        format!(
            "plugin.toml declares `type = \"{name}\"` but malbox-plugin-sdk's `{name}` feature \
             is not enabled; add `features = [\"{name}\"]` to the malbox-plugin-sdk dependency"
        ),
    ))
}

/// Expand `#[malbox::handlers]` on an impl block.
///
/// On error the item is still emitted (markers stripped) next to an empty
/// `fn main`, so the only diagnostic is the macro's own.
pub(crate) fn expand_handlers(item: &TokenStream) -> TokenStream {
    let input: ItemImpl = match syn::parse2(item.clone()) {
        Ok(input) => input,
        Err(e) => return error_output(&e, item),
    };
    match expand(input.clone()) {
        Ok(tokens) => tokens,
        Err(e) => {
            let mut input = input;
            strip_markers(&mut input);
            error_output(&e, &input)
        }
    }
}

fn error_output(error: &syn::Error, item: &impl ToTokens) -> TokenStream {
    let error = error.to_compile_error();
    quote! {
        #error
        #item
        fn main() {}
    }
}

/// Remove every handler marker from the impl block's methods.
fn strip_markers(input: &mut ItemImpl) {
    for item in &mut input.items {
        if let ImplItem::Fn(method) = item {
            method.attrs.retain(|attr| !is_any_marker(attr));
        }
    }
}

fn expand(mut input: ItemImpl) -> syn::Result<TokenStream> {
    let struct_ty = &*input.self_ty;
    let (manifest, toml_path) = manifest_codegen::read_manifest(struct_ty)?;
    let kind = match manifest.plugin.plugin_type {
        malbox_plugin_manifest::PluginTypeConfig::Host => PluginKind::Host,
        malbox_plugin_manifest::PluginTypeConfig::Guest => PluginKind::Guest,
    };
    require_feature(kind, struct_ty)?;
    manifest_codegen::check_declared_api(&manifest, struct_ty)?;
    let found = scan(&mut input, kind)?;
    let struct_ty = &*input.self_ty;
    // rustc does not track files a proc macro reads; `include_bytes!` makes
    // edits to plugin.toml rebuild the crate.
    let toml_path = toml_path.to_string_lossy().into_owned();

    let impls = match kind {
        PluginKind::Host => host_impls(struct_ty, &found),
        PluginKind::Guest => guest_impls(struct_ty, &found),
    };
    let main = match kind {
        PluginKind::Host => {
            let meta = manifest_codegen::meta(&manifest);
            quote! {
                fn main() {
                    let plugin: #struct_ty = ::core::default::Default::default();
                    let meta = #meta;
                    ::malbox_plugin_sdk::run_host(plugin, meta).expect("host plugin runtime error");
                }
            }
        }
        PluginKind::Guest => {
            let runtime = manifest_codegen::runtime_config(&manifest, struct_ty)?;
            quote! {
                fn main() {
                    const RUNTIME: ::malbox_plugin_sdk::runtime::guest::GuestRuntimeConfig = #runtime;
                    let plugin: #struct_ty = ::core::default::Default::default();
                    // Identity, directories and TLS come from the embedded
                    // configuration block embedded into this binary at
                    // provisioning.
                    ::malbox_plugin_sdk::runtime::guest::run_main(plugin, RUNTIME)
                }
            }
        }
    };

    Ok(quote! {
        #input

        #impls

        const _: &[u8] = include_bytes!(#toml_path);

        #main
    })
}

/// Find the tagged methods, check their shapes and strip the markers.
fn scan(input: &mut ItemImpl, kind: PluginKind) -> syn::Result<Found> {
    let mut found = Found::default();
    for item in &mut input.items {
        let ImplItem::Fn(method) = item else {
            continue;
        };
        let mut keep = Vec::with_capacity(method.attrs.len());
        for attr in std::mem::take(&mut method.attrs) {
            if is_handler_attr(&attr, "on_event") {
                let args: EventAttrArgs = attr.parse_args()?;
                add_event_handler(&mut found, method, args)?;
                continue;
            }
            let Some(&(marker, params, host_only)) = SINGLE_MARKERS
                .iter()
                .find(|(marker, _, _)| is_handler_attr(&attr, marker))
            else {
                keep.push(attr);
                continue;
            };
            attr.meta.require_path_only()?;
            if host_only && kind == PluginKind::Guest {
                return Err(syn::Error::new_spanned(
                    &attr,
                    format!("#[malbox::{marker}] is only available to host plugins"),
                ));
            }
            let handler = marked(method);
            if !params.contains(&handler.params) {
                return Err(syn::Error::new(
                    handler.span,
                    format!("#[malbox::{marker}] handler has the wrong number of parameters"),
                ));
            }
            if marker == "on_start" && handler.params == 1 {
                found.on_start_config = param_types(method).first().map(|ty| (*ty).clone());
            }
            if found.slot(marker).replace(handler).is_some() {
                return Err(syn::Error::new_spanned(
                    &attr,
                    format!("duplicate #[malbox::{marker}] handler"),
                ));
            }
        }
        method.attrs = keep;
    }

    if found.create_process.is_none()
        && let Some(resume) = &found.resume_process
    {
        return Err(syn::Error::new(
            resume.span,
            "#[malbox::resume_process] needs a #[malbox::create_process] handler",
        ));
    }
    if kind == PluginKind::Host
        && found.resume_process.is_none()
        && let Some(create) = &found.create_process
    {
        return Err(syn::Error::new(
            create.span,
            "host plugins with #[malbox::create_process] need a #[malbox::resume_process] handler",
        ));
    }
    Ok(found)
}

fn add_event_handler(
    found: &mut Found,
    method: &syn::ImplItemFn,
    args: EventAttrArgs,
) -> syn::Result<()> {
    let variant = args.variant.to_string();
    let Some(&(_, payload)) = EVENT_VARIANTS.iter().find(|(v, _)| *v == variant) else {
        let names: Vec<&str> = EVENT_VARIANTS.iter().map(|(v, _)| *v).collect();
        return Err(syn::Error::new_spanned(
            &args.variant,
            format!(
                "unknown event {variant}; expected one of: {}",
                names.join(", ")
            ),
        ));
    };
    let handler = marked(method);
    let max = if payload == Payload::None { 1 } else { 2 };
    if handler.params > max {
        return Err(syn::Error::new(
            handler.span,
            format!(
                "#[malbox::on_event({variant})] handlers take (&self), (&self, ctx: &Context){}",
                if max == 2 {
                    " or (&self, ctx: &Context, payload)"
                } else {
                    ""
                }
            ),
        ));
    }
    found.add_event(
        variant,
        EventHandler {
            method: handler.method,
            params: handler.params,
            returns: handler.returns,
            span: handler.span,
            kind: args.kind,
            source: args.source,
        },
    );
    Ok(())
}

/// `self.method(args)` as a statement, propagating an error when the
/// method returns one.
fn call(handler: &EventHandler, args: &TokenStream) -> TokenStream {
    let method = &handler.method;
    if handler.returns {
        quote_spanned! {handler.span=> self.#method(#args)?; }
    } else {
        quote_spanned! {handler.span=> self.#method(#args); }
    }
}

/// `self.method(args)` as the body of a method returning `Result<()>`.
fn tail_call(marked: &Marked, args: &TokenStream) -> TokenStream {
    let method = &marked.method;
    if marked.returns {
        quote_spanned! {marked.span=> self.#method(#args) }
    } else {
        quote_spanned! {marked.span=> self.#method(#args); ::core::result::Result::Ok(()) }
    }
}

/// `self.method(args)` returning its value, spanned at the handler.
fn value_call(marked: &Marked, args: &TokenStream) -> TokenStream {
    let method = &marked.method;
    quote_spanned! {marked.span=> self.#method(#args) }
}

/// The base trait methods both kinds share: `on_start`, `on_stop`,
/// `on_event`, `health_check`.
fn base_methods(found: &Found) -> TokenStream {
    let on_start = found.on_start.as_ref().map(|start| {
        let body = if let Some(config_ty) = &found.on_start_config {
            let call = tail_call(start, &quote! { config });
            quote! {
                let config: #config_ty =
                    ::malbox_plugin_sdk::internal::deserialize_config(raw_config)?;
                #call
            }
        } else {
            let call = tail_call(start, &TokenStream::new());
            quote! { let _ = raw_config; #call }
        };
        quote! {
            fn on_start(
                &self,
                raw_config: &::std::collections::HashMap<::std::string::String, ::std::string::String>,
            ) -> ::malbox_plugin_sdk::Result<()> {
                #body
            }
        }
    });
    let on_stop = found.on_stop.as_ref().map(|stop| {
        let call = tail_call(stop, &TokenStream::new());
        quote! {
            fn on_stop(&self) -> ::malbox_plugin_sdk::Result<()> {
                #call
            }
        }
    });
    let health_check = found.health_check.as_ref().map(|health| {
        let call = value_call(health, &TokenStream::new());
        quote! {
            fn health_check(&self) -> ::malbox_plugin_sdk::HealthStatus {
                #call
            }
        }
    });
    let on_event = on_event(&found.events);
    quote! { #on_start #on_stop #on_event #health_check }
}

/// The generated `on_event`: one match arm per variant calling its handlers
/// in source order.
fn on_event(events: &[(String, Vec<EventHandler>)]) -> Option<TokenStream> {
    if events.is_empty() {
        return None;
    }
    let arms = events.iter().map(|(variant, handlers)| {
        let payload = EVENT_VARIANTS
            .iter()
            .find(|(v, _)| v == variant)
            .map_or(Payload::None, |(_, p)| *p);
        let ident = syn::Ident::new(variant, Span::call_site());
        let uses_payload = handlers.iter().any(|h| h.params == 2)
            || handlers
                .iter()
                .any(|h| h.kind.is_some() || h.source.is_some());
        let (pattern, value) = match payload {
            Payload::None => (quote! { #ident }, TokenStream::new()),
            Payload::Field(field) => {
                let field = syn::Ident::new(field, Span::call_site());
                if uses_payload {
                    (
                        quote! { #ident { #field: __payload } },
                        quote! { *__payload },
                    )
                } else {
                    (quote! { #ident { .. } }, TokenStream::new())
                }
            }
            Payload::Ref | Payload::Copy if !uses_payload => {
                (quote! { #ident(_) }, TokenStream::new())
            }
            Payload::Ref => (quote! { #ident(__payload) }, quote! { __payload }),
            Payload::Copy => (quote! { #ident(__payload) }, quote! { *__payload }),
        };
        let calls = handlers.iter().map(|h| {
            let args = match h.params {
                0 => TokenStream::new(),
                1 => quote! { ctx },
                _ => quote! { ctx, #value },
            };
            let call = call(h, &args);
            let kind = h
                .kind
                .as_ref()
                .map(|kind| quote! { __payload.kind == #kind });
            let source = h
                .source
                .as_ref()
                .map(|source| quote! { __payload.source == #source });
            match (kind, source) {
                (None, None) => call,
                (Some(k), None) => quote! { if #k { #call } },
                (None, Some(s)) => quote! { if #s { #call } },
                (Some(k), Some(s)) => quote! { if #k && #s { #call } },
            }
        });
        quote! {
            ::malbox_plugin_sdk::Event::#pattern => {
                #(#calls)*
            }
        }
    });
    Some(quote! {
        fn on_event(
            &self,
            ctx: &::malbox_plugin_sdk::Context,
            event: &::malbox_plugin_sdk::Event,
        ) -> ::malbox_plugin_sdk::Result<()> {
            let _ = ctx;
            match event {
                #(#arms)*
                _ => {}
            }
            ::core::result::Result::Ok(())
        }
    })
}

/// `HostPlugin` and the host job trait impls.
fn host_impls(struct_ty: &syn::Type, found: &Found) -> TokenStream {
    let base = base_methods(found);
    let mut jobs = Vec::new();
    let mut job_impls = Vec::new();
    if let Some(analyze) = &found.analyze_artifact {
        let call = tail_call(analyze, &quote! { ctx });
        jobs.push(quote! { .analyze_artifact() });
        job_impls.push(quote! {
            impl ::malbox_plugin_sdk::plugin::host::AnalyzeArtifact for #struct_ty {
                fn analyze_artifact(
                    &self,
                    ctx: &::malbox_plugin_sdk::Context,
                ) -> ::malbox_plugin_sdk::Result<()> {
                    #call
                }
            }
        });
    }
    if let Some(run) = &found.run_detonation {
        let call = tail_call(run, &quote! { ctx, detonation });
        jobs.push(quote! { .run_detonation() });
        job_impls.push(quote! {
            impl ::malbox_plugin_sdk::plugin::host::RunDetonation for #struct_ty {
                fn run_detonation(
                    &self,
                    ctx: &::malbox_plugin_sdk::Context,
                    detonation: &::malbox_plugin_sdk::Detonation<'_>,
                ) -> ::malbox_plugin_sdk::Result<()> {
                    #call
                }
            }
        });
    }
    if let (Some(create), Some(resume)) = (&found.create_process, &found.resume_process) {
        let create_call = value_call(create, &quote! { ctx, spec });
        let resume_call = tail_call(resume, &quote! { ctx, pid });
        jobs.push(quote! { .create_process() });
        job_impls.push(quote! {
            impl ::malbox_plugin_sdk::plugin::host::CreateProcess for #struct_ty {
                fn create_process(
                    &self,
                    ctx: &::malbox_plugin_sdk::Context,
                    spec: &::malbox_plugin_sdk::LaunchSpec,
                ) -> ::malbox_plugin_sdk::Result<::malbox_plugin_sdk::LaunchOutcome> {
                    #create_call
                }

                fn resume_process(
                    &self,
                    ctx: &::malbox_plugin_sdk::Context,
                    pid: u32,
                ) -> ::malbox_plugin_sdk::Result<()> {
                    #resume_call
                }
            }
        });
    }
    let jobs = (!jobs.is_empty()).then(|| {
        quote! {
            fn jobs(&self) -> ::malbox_plugin_sdk::HostJobs<Self> {
                ::malbox_plugin_sdk::HostJobs::new() #(#jobs)*
            }
        }
    });
    quote! {
        impl ::malbox_plugin_sdk::HostPlugin for #struct_ty {
            #base
            #jobs
        }

        #(#job_impls)*
    }
}

/// `GuestPlugin` and the guest job trait impls.
fn guest_impls(struct_ty: &syn::Type, found: &Found) -> TokenStream {
    let base = base_methods(found);
    let creator = found.create_process.as_ref().map(|create| {
        let create_call = value_call(create, &quote! { ctx, launch });
        let resume_body = if let Some(resume) = &found.resume_process {
            tail_call(resume, &quote! { ctx, pid })
        } else {
            quote! {
                let _ = ctx;
                ::malbox_plugin_sdk::plugin::guest::default_resume(pid)
            }
        };
        quote! {
            impl ::malbox_plugin_sdk::plugin::guest::CreateProcess for #struct_ty {
                fn create_process(
                    &self,
                    ctx: &::malbox_plugin_sdk::Context,
                    launch: &::malbox_plugin_sdk::PreparedLaunch,
                ) -> ::malbox_plugin_sdk::Result<::malbox_plugin_sdk::LaunchOutcome> {
                    #create_call
                }

                fn resume_process(
                    &self,
                    ctx: &::malbox_plugin_sdk::Context,
                    pid: u32,
                ) -> ::malbox_plugin_sdk::Result<()> {
                    #resume_body
                }
            }
        }
    });
    let jobs = creator.is_some().then(|| {
        quote! {
            fn jobs(&self) -> ::malbox_plugin_sdk::GuestJobs<Self> {
                ::malbox_plugin_sdk::GuestJobs::new().create_process()
            }
        }
    });
    quote! {
        impl ::malbox_plugin_sdk::GuestPlugin for #struct_ty {
            #base
            #jobs
        }

        #creator
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_err(kind: PluginKind, item: TokenStream) -> String {
        let mut input: ItemImpl = syn::parse2(item).expect("test input parses");
        match scan(&mut input, kind) {
            Ok(_) => panic!("scan accepted invalid input"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn duplicate_marker() {
        let err = scan_err(
            PluginKind::Host,
            quote! { impl P {
                #[malbox::on_stop] fn a(&self) {}
                #[malbox::on_stop] fn b(&self) {}
            } },
        );
        assert!(err.contains("duplicate #[malbox::on_stop]"), "{err}");
    }

    #[test]
    fn resume_without_create() {
        for kind in [PluginKind::Host, PluginKind::Guest] {
            let err = scan_err(
                kind,
                quote! { impl P { #[malbox::resume_process] fn r(&self, c: &C, p: u32) {} } },
            );
            assert!(err.contains("needs a #[malbox::create_process]"), "{err}");
        }
    }

    #[test]
    fn host_create_without_resume() {
        let item = quote! { impl P { #[malbox::create_process] fn c(&self, c: &C, s: &S) {} } };
        let err = scan_err(PluginKind::Host, item.clone());
        assert!(err.contains("need a #[malbox::resume_process]"), "{err}");
        let mut input: ItemImpl = syn::parse2(item).expect("test input parses");
        assert!(scan(&mut input, PluginKind::Guest).is_ok());
    }

    #[test]
    fn guest_rejects_host_only_marker() {
        let err = scan_err(
            PluginKind::Guest,
            quote! { impl P { #[malbox::analyze_artifact] fn a(&self, c: &C) {} } },
        );
        assert!(err.contains("only available to host plugins"), "{err}");
    }

    #[test]
    fn unknown_event_variant() {
        let err = scan_err(
            PluginKind::Host,
            quote! { impl P { #[malbox::on_event(Nope)] fn e(&self) {} } },
        );
        assert!(err.contains("unknown event Nope"), "{err}");
    }

    #[test]
    fn filter_on_non_custom_variant() {
        let err = scan_err(
            PluginKind::Host,
            quote! { impl P { #[malbox::on_event(TaskCreated, kind = "x")] fn e(&self) {} } },
        );
        assert!(err.contains("only apply to Custom"), "{err}");
    }

    #[test]
    fn duplicate_filter() {
        let err = scan_err(
            PluginKind::Host,
            quote! { impl P { #[malbox::on_event(Custom, kind = "a", kind = "b")] fn e(&self) {} } },
        );
        assert!(err.contains("duplicate filter"), "{err}");
    }

    #[test]
    fn too_many_params() {
        let err = scan_err(
            PluginKind::Host,
            quote! { impl P { #[malbox::on_event(ConfigReloaded)] fn e(&self, c: &C, x: u8) {} } },
        );
        assert!(err.contains("handlers take"), "{err}");
        let err = scan_err(
            PluginKind::Host,
            quote! { impl P { #[malbox::on_stop] fn s(&self, x: u8) {} } },
        );
        assert!(err.contains("wrong number of parameters"), "{err}");
    }

    #[test]
    fn marker_on_other_path_is_recognised() {
        let mut input: ItemImpl = syn::parse2(quote! { impl P {
            #[malbox_plugin_sdk::analyze_artifact] fn a(&self, c: &C) {}
        } })
        .expect("test input parses");
        let found = scan(&mut input, PluginKind::Host).expect("valid input");
        assert!(found.analyze_artifact.is_some());
        let ImplItem::Fn(method) = &input.items[0] else {
            panic!("expected a method");
        };
        assert!(method.attrs.is_empty(), "marker not stripped");
    }

    #[test]
    fn marker_with_arguments_rejected() {
        let err = scan_err(
            PluginKind::Host,
            quote! { impl P { #[malbox::on_stop(now)] fn s(&self) {} } },
        );
        assert!(err.contains("unexpected token"), "{err}");
    }
}
