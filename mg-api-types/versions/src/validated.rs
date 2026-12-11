// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Runtime refinement for API structs.
//!
//! [`validated!`] encodes a [refinement type] by checking its predicates
//! in `new`. During deserialization, Serde decodes the fields into a local
//! struct and passes them to `new`.
//!
//! Declare the fields just once for both the struct and its affiliated
//! Serde decoder. The struct derives its own JSON Schema. The [`refined`]
//! crate uses a `Refinement<T, P>` wrapper for runtime refinements. The
//! generated constructor and deserialization were inspired by [`nutype`].
//! See [Flux] for static refinement checking in Rust.
//!
//! [refinement type]: https://arxiv.org/abs/2010.07763
//! [`refined`]: https://docs.rs/refined
//! [`nutype`]: https://docs.rs/nutype
//! [Flux]: https://arxiv.org/abs/2207.04034

/// Declare a struct with predicates on its fields.
///
/// After the struct, write `type Error = E;` and then one or more predicates
/// of the form `fn name(value) { ... }`. `value` behaves as a shared reference
/// to the struct itself, and the macro gives each predicate the return type of
/// `Result<(), E>`: `Ok(())` if `value` satisfies the predicate or an
/// error explaining failure. `E` is also the error type of `new`.
///
/// The macro generates an inherent `impl` for the struct.
///
/// - Using declaration order, `new` takes the fields and runs through
///   the predicates. Validation fails fast by returning the first error.
/// - Predicate names must be distinct from `new` and the field accessors.
/// - The `const` accessors borrow the fields, which are private to the
///   declaring module. Code within the declaring module must preserve the
///   predicates when it uses a struct literal or assigns to a field.
///
/// Derive attributes, like `Serialize` and `JsonSchema`, can be added as
/// necessary. The macro always generates `Deserialize` — don't derive it.
/// The generated impl decodes into a local struct that shares the type's
/// name and fields and retains its direct `#[serde(...)]` attributes, and
/// then calls `new`. The error type must implement `Display` for Serde to
/// report back the failed predicate check.
///
/// # Version conversions
///
/// Use `TryFrom` to convert from an earlier [API version]'s type when it
/// admits values that fail the predicates. The conversion can use `From`
/// when the source type already guarantees them.
///
/// [API version]: https://github.com/oxidecomputer/dropshot-api-manager/blob/main/guides/new-version.md
///
/// # Restrictions
///
/// - Only structs with named fields are accepted, without generics,
///   lifetimes, or field visibility.
/// - For recursive fields, use a module-qualified path; e.g.,
///   `Box<self::Tree>`, or a type alias defined outside of the decoder itself.
///   In the decoder's field list, an unqualified `Tree` or `Self` refers to
///   the decoder itself. `impl Arbitrary;` uses each field's `Arbitrary`
///   impl, meaning that recursive fields like `Option<Box<self::Tree>>` fail
///   to compile with a cycle in `Arbitrary::Parameters`. To break the cycle,
///   give the recursive field a wrapper type with its own bounded strategy.
/// - The macro rejects `#[cfg]` and `#[cfg_attr]` declarations on the struct
///   or its fields. To conditionally include the type, place `#[cfg]` on
///   the macro invocation directly.
/// - Do not attempt to derive `Default` or `Arbitrary` on the struct. Both
///   construct values without executing `new`, while bypassing its predicates.
///   For test-only `Arbitrary` implementations, place `impl Arbitrary;` or
///   `impl Arbitrary = f;` between `type Error = E;` and the predicates.
///   With `impl Arbitrary = f;`, `f()` supplies a strategy over the field
///   tuple. Both forms of `Arbitrary` pass each tuple through `new`.
///
/// # Examples
///
/// The route keys in `v15::mrib::route_key` are based on the following
/// example. The field types constrain the group and source to IPv4. The
/// predicate requires a source when the group address is within the
/// source-specific multicast (SSM) range.
///
/// ```text
/// validated! {
///     /// IPv4 multicast route key.
///     #[derive(Debug, Clone, Copy, Serialize, JsonSchema)]
///     pub struct MulticastRouteKeyV4 {
///         group: ExternalMulticastIpv4,
///         source: Option<UnicastAddrV4>,
///     }
///
///     type Error = MulticastRouteError;
///     impl Arbitrary;
///
///     fn ssm_has_source(key) {
///         require_ssm_source(key.group.into(), key.source.is_some())
///     }
/// }
/// ```
///
/// The IPv4 route key uses `impl Arbitrary = strategies::v4_fields;`.
/// Both route key strategies sample the group first and always supply
/// a source for an SSM group.
///
/// In the `Window` example, `ordered` runs before `narrow`.
///
/// ```text
/// validated! {
///     #[derive(Debug, PartialEq, Eq, Serialize)]
///     struct Window {
///         start: u8,
///         end: u8,
///     }
///
///     type Error = WindowError;
///
///     fn ordered(window) {
///         if window.start <= window.end {
///             Ok(())
///         } else {
///             Err(WindowError::OutOfOrder)
///         }
///     }
///
///     fn narrow(window) {
///         if window.end.abs_diff(window.start) <= 10 {
///             Ok(())
///         } else {
///             Err(WindowError::TooWide)
///         }
///     }
/// }
/// ```
macro_rules! validated {
    // `#[cfg]` can remove a field that `new`, the accessors, and the decoder
    // hold a reference to. `#[cfg_attr]` can also add `#[cfg]` to the struct or
    // a field.
    (@check_attr cfg $($rest:tt)*) => {
        ::core::compile_error!(
            "`validated!` rejects `#[cfg]` on the struct or its fields"
        );
    };
    (@check_attr cfg_attr $($rest:tt)*) => {
        ::core::compile_error!(
            "`validated!` rejects `#[cfg_attr]` on the struct or its fields"
        );
    };
    (@check_attr $($attr:tt)*) => {};

    // Build the local decoder struct for `Deserialize`. Attributes arrive as
    // raw tokens because a `meta` fragment can't be matched against `serde`
    // again once captured. `@container` retains only the struct's
    // `#[serde(...)]` attributes.
    //
    // No other derives are necessary for the decoder, and
    // `#[schemars(...)]` fails to compile without a `JsonSchema` derivation.
    (@container $name:ident [$($kept:tt)*] [] $fields:tt) => {
        $crate::validated::validated!(
            @fields $name [$($kept)*] [] $fields
        );
    };
    (
        @container $name:ident [$($kept:tt)*]
        [#[serde $($args:tt)*] $($rest:tt)*] $fields:tt
    ) => {
        $crate::validated::validated!(
            @container $name [$($kept)* #[serde $($args)*]] [$($rest)*]
            $fields
        );
    };
    (
        @container $name:ident [$($kept:tt)*]
        [#[$($other:tt)*] $($rest:tt)*] $fields:tt
    ) => {
        $crate::validated::validated!(
            @container $name [$($kept)*] [$($rest)*] $fields
        );
    };

    // `@fields` walks over the fields sequentially, handing each field's
    // attributes to `@field`, which maintains the `#[serde(...)]` ones and
    // appends the field to the output. The forwarding arms match the
    // bracketed type as one `tt`. Once there are no attributes left to parse,
    // `@field` matches the bracket contents as a `ty`.
    (@fields $name:ident [$($container:tt)*] [$($out:tt)*] []) => {
        #[derive(::serde::Deserialize)]
        $($container)*
        struct $name {
            $($out)*
        }
    };
    (
        @fields $name:ident $container:tt [$($out:tt)*]
        [{ [$($attrs:tt)*] $field:ident: $field_ty:ty } $($rest:tt)*]
    ) => {
        $crate::validated::validated!(
            @field $name $container [$($out)*] [] [$($attrs)*]
            $field [$field_ty] [$($rest)*]
        );
    };

    (
        @field $name:ident $container:tt [$($out:tt)*] [$($kept:tt)*] []
        $field:ident [$field_ty:ty] [$($rest:tt)*]
    ) => {
        $crate::validated::validated!(
            @fields $name $container [$($out)* $($kept)* $field: $field_ty,]
            [$($rest)*]
        );
    };
    (
        @field $name:ident $container:tt $out:tt [$($kept:tt)*]
        [#[serde $($args:tt)*] $($attrs:tt)*]
        $field:ident $field_ty:tt $rest:tt
    ) => {
        $crate::validated::validated!(
            @field $name $container $out [$($kept)* #[serde $($args)*]]
            [$($attrs)*] $field $field_ty $rest
        );
    };
    (
        @field $name:ident $container:tt $out:tt $kept:tt
        [#[$($other:tt)*] $($attrs:tt)*]
        $field:ident $field_ty:tt $rest:tt
    ) => {
        $crate::validated::validated!(
            @field $name $container $out $kept [$($attrs)*] $field $field_ty
            $rest
        );
    };

    // Opt in to a test-only implementation of Proptest's `Arbitrary` trait
    // using `impl Arbitrary;`.
    //
    // The generated strategy samples the fields as a tuple and passes
    // them to `new`. It yields the constructed value if `new` succeeds.
    // A predicate that rarely passes can exhaust Proptest's local rejection
    // budget.
    // https://proptest-rs.github.io/proptest/proptest/tutorial/filtering.html
    //
    // `impl Arbitrary = f;` uses `f()` to supply a strategy for the field
    // tuple. Generating fields together can reduce rejections when
    // independently sampled fields rarely satisfy the predicates.
    // `new` still checks each tuple no matter what.
    //
    // Any other name after `impl` fails to compile with an explicit error.
    (@arbitrary [] $name:ident $fields:tt) => {};
    (
        @arbitrary [Arbitrary] $name:ident {
            $($field:ident: $field_ty:ty),*
        }
    ) => {
        #[cfg(test)]
        impl ::proptest::arbitrary::Arbitrary for $name {
            type Parameters = <
                ($($field_ty,)*) as ::proptest::arbitrary::Arbitrary
            >::Parameters;
            type Strategy = ::proptest::strategy::BoxedStrategy<Self>;

            fn arbitrary_with(params: Self::Parameters) -> Self::Strategy {
                use ::proptest::arbitrary::any_with;
                use ::proptest::strategy::Strategy;

                any_with::<($($field_ty,)*)>(params)
                    .prop_filter_map(
                        concat!(stringify!($name), " predicate failed"),
                        |($($field,)*)| Self::new($($field),*).ok(),
                    )
                    .boxed()
            }
        }
    };
    (
        @arbitrary [Arbitrary = $strategy:path] $name:ident {
            $($field:ident: $field_ty:ty),*
        }
    ) => {
        #[cfg(test)]
        impl ::proptest::arbitrary::Arbitrary for $name {
            type Parameters = ();
            type Strategy = ::proptest::strategy::BoxedStrategy<Self>;

            fn arbitrary_with((): Self::Parameters) -> Self::Strategy {
                use ::proptest::strategy::Strategy;

                $strategy()
                    .prop_filter_map(
                        concat!(stringify!($name), " predicate failed"),
                        |($($field,)*)| Self::new($($field),*).ok(),
                    )
                    .boxed()
            }
        }
    };
    (@arbitrary [$other:ident $($rest:tt)*] $name:ident $fields:tt) => {
        ::core::compile_error!(concat!(
            "`validated!` expected `impl Arbitrary;` or ",
            "`impl Arbitrary = strategy;`, found `impl ",
            stringify!($other $($rest)*),
            ";`"
        ));
    };

    (
        $(#[$($attr:tt)*])*
        $vis:vis struct $name:ident {
            $(
                $(#[$($field_attr:tt)*])*
                $field:ident: $field_ty:ty
            ),* $(,)?
        }

        type Error = $error:ty;
        $(impl $arbitrary:ident $(= $strategy:path)?;)?

        $(fn $predicate:ident($value:ident) $check:block)+
    ) => {
        $(
            $crate::validated::validated!(@check_attr $($attr)*);
        )*
        $(
            $(
                $crate::validated::validated!(@check_attr $($field_attr)*);
            )*
        )*

        $(#[$($attr)*])*
        $vis struct $name {
            $(
                $(#[$($field_attr)*])*
                $field: $field_ty,
            )*
        }

        impl $name {
            #[doc = concat!(
                "Create a `", stringify!($name), "` if its fields satisfy ",
                "the rules in the type's documentation. Deserialization ",
                "also goes through `new`.\n\n",
                "# Errors\n\n",
                "Returns a single [`", stringify!($error), "`] from the ",
                "first failing check, in declaration order.",
            )]
            $vis fn new(
                $($field: $field_ty),*
            ) -> ::core::result::Result<Self, $error> {
                // Predicates take `&Self`, ensuring the value exists before
                // they run. `new` returns the value iff all of the
                // predicates pass.
                let value = Self { $($field),* };
                $(Self::$predicate(&value)?;)+
                ::core::result::Result::Ok(value)
            }

            $(
                #[doc = concat!("Return the `", stringify!($field), "` field.")]
                #[inline]
                $vis const fn $field(&self) -> &$field_ty {
                    &self.$field
                }
            )*

            $(
                fn $predicate(
                    $value: &Self,
                ) -> ::core::result::Result<(), $error> $check
            )+
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D>(
                deserializer: D,
            ) -> ::core::result::Result<Self, D::Error>
            where
                D: ::serde::Deserializer<'de>,
            {
                // The decoder reuses `$name` so that Serde's errors point to
                // the outer type. `Self::new`(below) still calls the outer
                // constructor.
                $crate::validated::validated!(
                    @container $name []
                    [$(#[$($attr)*])*]
                    [$({ [$(#[$($field_attr)*])*] $field: $field_ty })*]
                );

                let $name { $($field),* } =
                    <$name as ::serde::Deserialize>::deserialize(deserializer)?;
                Self::new($($field),*)
                    .map_err(<D::Error as ::serde::de::Error>::custom)
            }
        }

        $crate::validated::validated!(
            @arbitrary [$($arbitrary $(= $strategy)?)?] $name {
                $($field: $field_ty),*
            }
        );
    };

    // This arm matches a struct with optional `type Error` and `impl`
    // declarations and no predicates. If predicates follow the struct
    // without a `type Error` line, rustc reports "no rules expected".
    // https://doc.rust-lang.org/reference/macros-by-example.html#transcribing
    (
        $(#[$($attr:tt)*])*
        $vis:vis struct $name:ident { $($body:tt)* }

        $(type Error = $error:ty;)?
        $(impl $arbitrary:ident $(= $strategy:path)?;)?
    ) => {
        ::core::compile_error!(
            "`validated!` needs `type Error = E;` and at least one predicate"
        );
    };
}

pub(crate) use validated;

#[cfg(test)]
mod tests {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    use proptest::prelude::*;
    use schemars::JsonSchema;
    use serde::Serialize;

    use crate::v15::mrib::{
        ExternalMulticastIpv4, MulticastRouteError, UnicastAddrV4,
        require_ssm_source,
    };

    #[derive(Debug, PartialEq, Eq)]
    struct OutOfOrder;

    impl std::fmt::Display for OutOfOrder {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("low exceeds high")
        }
    }

    validated! {
        // `schema_follows_struct` checks that these docs reach the
        // schema.
        /// An inclusive range.
        ///
        /// The bounds satisfy `low <= high`.
        #[derive(
            Debug,
            Clone,
            Copy,
            PartialEq,
            Eq,
            PartialOrd,
            Ord,
            Hash,
            Serialize,
            JsonSchema,
        )]
        // `decode_checks_fields_and_retains_attrs` checks that the decoder
        // retains this container attr.
        #[serde(deny_unknown_fields)]
        struct Range {
            /// Lower bound.
            // The decoder has no `JsonSchema` derive, so this only compiles
            // if the decoder drops it.
            #[schemars(range(max = 255))]
            low: u8,
            /// Upper bound.
            // `decode_checks_fields_and_retains_attrs` checks that the
            // decoder retains this field attr.
            #[serde(rename = "hi")]
            high: u8,
        }

        type Error = OutOfOrder;
        impl Arbitrary;

        fn ordered(range) {
            if range.low <= range.high { Ok(()) } else { Err(OutOfOrder) }
        }
    }

    fn hash_of(value: &impl Hash) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn new_checks_fields() {
        let range = Range::new(1, 2).unwrap();
        assert_eq!((*range.low(), *range.high()), (1, 2));
        assert_eq!(Range::new(2, 1).unwrap_err(), OutOfOrder);
    }

    #[derive(Debug, PartialEq, Eq)]
    enum WindowError {
        OutOfOrder,
        TooWide,
    }

    impl std::fmt::Display for WindowError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::OutOfOrder => f.write_str("start exceeds end"),
                Self::TooWide => f.write_str("window exceeds 10"),
            }
        }
    }

    validated! {
        #[derive(Debug, PartialEq, Eq, Serialize)]
        struct Window {
            start: u8,
            end: u8,
        }

        type Error = WindowError;

        fn ordered(window) {
            if window.start <= window.end {
                Ok(())
            } else {
                Err(WindowError::OutOfOrder)
            }
        }

        fn narrow(window) {
            if window.end.abs_diff(window.start) <= 10 {
                Ok(())
            } else {
                Err(WindowError::TooWide)
            }
        }
    }

    #[test]
    fn predicates_run_in_declared_order() {
        let window = Window::new(1, 5).unwrap();
        assert_eq!((*window.start(), *window.end()), (1, 5));
        assert_eq!(Window::new(5, 1).unwrap_err(), WindowError::OutOfOrder);
        assert_eq!(Window::new(1, 50).unwrap_err(), WindowError::TooWide);
        assert_eq!(Window::new(50, 1).unwrap_err(), WindowError::OutOfOrder);

        let err = serde_json::from_str::<Window>(r#"{"start":50,"end":1}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("start exceeds end"), "{err}");
    }

    #[test]
    fn decode_checks_fields_and_retains_attrs() {
        let range: Range = serde_json::from_str(r#"{"low":1,"hi":2}"#).unwrap();
        assert_eq!(range, Range::new(1, 2).unwrap());

        let err = serde_json::from_str::<Range>(r#"{"low":2,"hi":1}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("low exceeds high"), "{err}");

        let err = serde_json::from_str::<Range>(r#"{"low":1}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing field `hi`"), "{err}");

        let err = serde_json::from_str::<Range>(r#"{"low":1,"hi":2,"x":0}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown field `x`"), "{err}");
    }

    #[test]
    fn schema_follows_struct() {
        let schema =
            serde_json::to_value(schemars::schema_for!(Range)).unwrap();
        assert_eq!(schema["title"], "Range", "{schema}");
        assert_eq!(
            schema["description"],
            "An inclusive range.\n\nThe bounds satisfy `low <= high`.",
            "{schema}"
        );
        let mut properties = schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        properties.sort_unstable();
        assert_eq!(properties, ["hi", "low"], "{schema}");
    }

    proptest! {
        #[test]
        fn encoding_round_trips(range: Range) {
            let json = serde_json::to_string(&range).unwrap();
            prop_assert_eq!(
                serde_json::from_str::<Range>(&json).unwrap(),
                range
            );
        }

        #[test]
        fn ord_and_hash_follow_fields(a: Range, b: Range) {
            let fields = |r: &Range| (*r.low(), *r.high());
            prop_assert_eq!(a.cmp(&b), fields(&a).cmp(&fields(&b)));
            prop_assert_eq!(a == b, fields(&a) == fields(&b));
            prop_assert_eq!(hash_of(&a), hash_of(&fields(&a)));
        }
    }

    validated! {
        /// IPv4 multicast route key.
        #[derive(Debug, Clone, Copy, Serialize, JsonSchema)]
        pub struct MulticastRouteKeyV4 {
            group: ExternalMulticastIpv4,
            source: Option<UnicastAddrV4>,
        }

        type Error = MulticastRouteError;
        impl Arbitrary;

        fn ssm_has_source(key) {
            require_ssm_source(key.group.into(), key.source.is_some())
        }
    }

    #[test]
    fn example_requires_a_source_for_ssm_groups() {
        let ssm =
            ExternalMulticastIpv4::new("232.1.2.3".parse().unwrap()).unwrap();
        let asm =
            ExternalMulticastIpv4::new("239.1.2.3".parse().unwrap()).unwrap();
        let src = UnicastAddrV4::new("192.0.2.1".parse().unwrap()).unwrap();

        assert!(matches!(
            MulticastRouteKeyV4::new(ssm, None),
            Err(MulticastRouteError::SsmRequiresSource { .. })
        ));
        let key = MulticastRouteKeyV4::new(ssm, Some(src)).unwrap();
        assert_eq!((*key.group(), *key.source()), (ssm, Some(src)));
        assert!(MulticastRouteKeyV4::new(asm, None).is_ok());
        assert!(
            serde_json::from_str::<MulticastRouteKeyV4>(
                r#"{"group":"232.1.2.3"}"#
            )
            .is_err()
        );
    }
}
