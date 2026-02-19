//! Procedural macros for deep_inspector benchmark profiling

use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, ItemFn, Meta, Token};
use syn::punctuated::Punctuated;

/// Attribute macro that automatically profiles a Criterion benchmark function.
///
/// Always uses the most aggressive profiling configuration with:
/// - 1000Hz sampling rate
/// - Hardware PMU counters enabled
/// - jemalloc statistics tracking
/// - Thread monitoring enabled
///
/// # Usage
///
/// ```rust
/// use criterion::{black_box, criterion_group, criterion_main, Criterion};
/// use deep_inspector::profile_bench;
///
/// #[profile_bench]
/// fn bench_my_function(c: &mut Criterion) {
///     c.bench_function("my_function", |b| {
///         b.iter(|| {
///             // Your benchmark code here
///         })
///     });
/// }
/// ```
#[proc_macro_attribute]
pub fn profile_bench(_args: TokenStream, input: TokenStream) -> TokenStream {
    // Ignore any arguments - always use the default aggressive configuration
    let input_fn = parse_macro_input!(input as ItemFn);

    // Extract function information
    let fn_name = &input_fn.sig.ident;
    let fn_name_str = fn_name.to_string();
    let fn_vis = &input_fn.vis;
    let fn_sig = &input_fn.sig;
    let fn_block = &input_fn.block;
    let fn_attrs = &input_fn.attrs;

    // Generate the wrapped function - always use default (aggressive) configuration
    let output = quote! {
        #(#fn_attrs)*
        #fn_vis #fn_sig {
            // Initialize profiler with default aggressive configuration
            let _profiler = ::deep_inspector::BenchProfiler::new(#fn_name_str);

            // Execute original function body
            #fn_block

            // Profiler will automatically generate report on drop
        }
    };

    TokenStream::from(output)
}


/// Procedural macro for profiling an entire criterion group
///
/// # Usage
///
/// ```rust
/// use criterion::{criterion_group, criterion_main, Criterion};
/// use deep_inspector::profile_group;
///
/// fn bench_suite(c: &mut Criterion) {
///     // Multiple benchmarks
/// }
///
/// profile_group!(benches, bench_suite);
/// criterion_main!(benches);
/// ```
#[proc_macro]
pub fn profile_group(input: TokenStream) -> TokenStream {
    let input_str = input.to_string();
    let parts: Vec<&str> = input_str.split(',').map(|s| s.trim()).collect();

    if parts.len() != 2 {
        return TokenStream::from(quote! {
            compile_error!("profile_group! expects exactly 2 arguments: group_name, function_name");
        });
    }

    let group_name = parts[0];
    let fn_name = parts[1];

    // Generate a wrapper function and criterion_group! invocation
    let wrapper_fn_name = format!("_profiled_{}", fn_name);

    let output = quote! {
        #[::deep_inspector::profile_bench]
        fn #wrapper_fn_name(c: &mut ::criterion::Criterion) {
            #fn_name(c)
        }

        ::criterion::criterion_group!(#group_name, #wrapper_fn_name);
    };

    // This is a bit hacky but works for simple cases
    // In a real implementation, we'd parse the tokens properly
    output.to_string().parse().unwrap()
}


/// Attribute macro for lightweight per-function hardware counter profiling.
///
/// Inserts a `RegionGuard` that measures cycles, instructions, cache misses,
/// and other PMU counters for the function's execution. Counters are accumulated
/// in a per-thread call tree and reported via `RegionRegistry`.
///
/// **Zero cost** when the `profiling` feature is disabled — compiles away completely.
///
/// # Options
///
/// - `no_inline`: Add `#[inline(never)]` when profiling is enabled, ensuring the
///   function boundary is visible to sampling profilers. The attribute is removed
///   when profiling is disabled, allowing normal inlining in production.
///
/// # Examples
///
/// ```rust,ignore
/// use deep_inspector_macros::profile;
///
/// #[profile]
/// fn compute(data: &[f64]) -> f64 {
///     data.iter().sum()
/// }
///
/// #[profile(no_inline)]
/// fn process(data: &mut [f64]) -> f64 {
///     data.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap());
///     data.iter().sum()
/// }
/// ```
#[proc_macro_attribute]
pub fn profile(args: TokenStream, input: TokenStream) -> TokenStream {
    // Capture source text BEFORE parsing consumes the stream
    let source_text = input.to_string();
    let input_fn = parse_macro_input!(input as ItemFn);

    // Parse options
    let mut no_inline = false;
    if !args.is_empty() {
        let meta_list = syn::parse::Parser::parse(
            Punctuated::<Meta, Token![,]>::parse_terminated,
            args,
        );
        if let Ok(metas) = meta_list {
            for meta in metas {
                if let Meta::Path(path) = &meta {
                    if path.is_ident("no_inline") {
                        no_inline = true;
                    }
                }
            }
        }
    }

    // Build the fully qualified region name: "module::function"
    let fn_name = &input_fn.sig.ident;
    let fn_name_str = fn_name.to_string();
    let fn_vis = &input_fn.vis;
    let fn_sig = &input_fn.sig;
    let fn_block = &input_fn.block;
    let fn_attrs = &input_fn.attrs;

    let no_inline_attr = if no_inline {
        quote! { #[cfg_attr(feature = "profiling", inline(never))] }
    } else {
        quote! {}
    };

    let output = quote! {
        #(#fn_attrs)*
        #no_inline_attr
        #fn_vis #fn_sig {
            // Register source text once per function (zero cost after first call)
            #[cfg(feature = "profiling")]
            {
                static __SYMBIOT_SRC: ::std::sync::Once = ::std::sync::Once::new();
                __SYMBIOT_SRC.call_once(|| {
                    ::deep_inspector::source_registry::register_source(
                        #fn_name_str,
                        file!(),
                        line!(),
                        #source_text,
                    );
                });
            }

            #[cfg(feature = "profiling")]
            let _region_guard = ::deep_inspector::RegionGuard::new(#fn_name_str);

            #fn_block
        }
    };

    TokenStream::from(output)
}