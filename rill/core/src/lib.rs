//! Synchronous, single-use capability graphs. Names belong to the application.
//! Publish a shared handle as the value when another provider needs to retain it.
//!
//! ```
//! use rill_core::Registry;
//! use std::sync::Arc;
//!
//! struct Outbound(String);
//! struct Inbound(Arc<Outbound>);
//! fn build_outbound(address: String) -> std::io::Result<Outbound> {
//!     Ok(Outbound(address))
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let address = String::from("localhost:9000");
//! let mut registry = Registry::new();
//! registry.register("outbound", &[], move |_| Ok(Arc::new(build_outbound(address)?)))?;
//! registry.register("inbound", &["outbound"], |deps| {
//!     Ok(Inbound(Arc::clone(deps.get::<Arc<Outbound>>("outbound")?)))
//! })?;
//! let runtime = registry.start(&["inbound"])?;
//! let inbound = runtime.get::<Inbound>("inbound")?;
//! assert_eq!(inbound.0.0, "localhost:9000");
//! assert!(Arc::ptr_eq(&inbound.0, runtime.get("outbound")?));
//! runtime.shutdown();
//! # Ok(()) }
//! ```
#![forbid(unsafe_code)]

use std::{
    any::{Any, type_name},
    collections::{HashMap, HashSet},
    fmt,
};

/// Factory failures retain their original error as the source.
pub type FactoryError = Box<dyn std::error::Error>;

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Duplicate(String),
    Missing(String),
    Cycle(Vec<String>),
    Undeclared(String),
    TypeMismatch {
        name: String,
        expected: &'static str,
    },
    Start {
        name: String,
        source: FactoryError,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Duplicate(name) => write!(f, "duplicate provider: {name}"),
            Self::Missing(name) => write!(f, "missing capability: {name}"),
            Self::Cycle(path) => write!(f, "dependency cycle: {}", path.join(" -> ")),
            Self::Undeclared(name) => write!(f, "undeclared dependency: {name}"),
            Self::TypeMismatch { name, expected } => write!(f, "expected {expected} for {name}"),
            Self::Start { name, source } => write!(f, "failed to start {name}: {source}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Start { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

type Values = HashMap<String, Box<dyn Any>>;

fn lookup<'a, T: Any>(values: &'a Values, name: &str) -> Result<&'a T, Error> {
    values
        .get(name)
        .ok_or_else(|| Error::Missing(name.into()))?
        .downcast_ref()
        .ok_or_else(|| Error::TypeMismatch {
            name: name.into(),
            expected: type_name::<T>(),
        })
}

/// A factory can only read its direct, declared dependencies.
pub struct Dependencies<'a> {
    names: &'a [String],
    values: &'a Values,
}

impl Dependencies<'_> {
    pub fn get<T: Any>(&self, name: &str) -> Result<&T, Error> {
        if !self.names.iter().any(|n| n == name) {
            return Err(Error::Undeclared(name.into()));
        }
        lookup(self.values, name)
    }
}

type Factory<'a> = Box<dyn FnOnce(&Dependencies<'_>) -> Result<Box<dyn Any>, FactoryError> + 'a>;
type Stop<'a> = Box<dyn FnOnce(Box<dyn Any>) + 'a>;

struct Provider<'a> {
    dependencies: Vec<String>,
    factory: Factory<'a>,
    stop: Stop<'a>,
}

/// Each name has exactly one provider. Closures may borrow local state;
/// published values must be 'static for checked type erasure.
#[derive(Default)]
pub struct Registry<'a> {
    providers: HashMap<String, Provider<'a>>,
}

impl<'a> Registry<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Release the value by dropping it during shutdown.
    pub fn register<T: Any>(
        &mut self,
        name: &str,
        dependencies: &[&str],
        factory: impl FnOnce(&Dependencies<'_>) -> Result<T, FactoryError> + 'a,
    ) -> Result<(), Error> {
        self.register_with_stop(name, dependencies, factory, drop)
    }

    /// `stop` receives the published value once, before its dependencies stop.
    /// It must not panic. A failing factory cleans up its own partial work.
    pub fn register_with_stop<T: Any>(
        &mut self,
        name: &str,
        dependencies: &[&str],
        factory: impl FnOnce(&Dependencies<'_>) -> Result<T, FactoryError> + 'a,
        stop: impl FnOnce(T) + 'a,
    ) -> Result<(), Error> {
        if self.providers.contains_key(name) {
            return Err(Error::Duplicate(name.into()));
        }
        self.providers.insert(
            name.into(),
            Provider {
                dependencies: dependencies.iter().map(|s| s.to_string()).collect(),
                factory: Box::new(move |deps| Ok(Box::new(factory(deps)?))),
                stop: Box::new(move |value| {
                    stop(*value.downcast::<T>().expect("paired factory type"))
                }),
            },
        );
        Ok(())
    }

    /// Validate only the selected graph, without invoking any factory.
    /// Root and dependency declaration order break ties.
    pub fn plan(&self, roots: &[&str]) -> Result<Vec<String>, Error> {
        let mut order = Vec::new();
        let mut done = HashSet::new();
        let mut path = Vec::new();
        for &root in roots {
            self.visit(root, &mut path, &mut done, &mut order)?;
        }
        Ok(order)
    }

    fn visit<'b>(
        &'b self,
        name: &'b str,
        path: &mut Vec<&'b str>,
        done: &mut HashSet<&'b str>,
        order: &mut Vec<String>,
    ) -> Result<(), Error> {
        if done.contains(name) {
            return Ok(());
        }
        if let Some(index) = path.iter().position(|&item| item == name) {
            path.push(name);
            return Err(Error::Cycle(
                path[index..].iter().map(|s| s.to_string()).collect(),
            ));
        }
        let provider = self
            .providers
            .get(name)
            .ok_or_else(|| Error::Missing(name.into()))?;
        path.push(name);
        for dep in &provider.dependencies {
            self.visit(dep, path, done, order)?;
        }
        path.pop();
        done.insert(name);
        order.push(name.into());
        Ok(())
    }

    /// Validate all roots first, then start each selected provider once.
    /// On failure the partial runtime rolls back through the same Drop path.
    pub fn start(mut self, roots: &[&str]) -> Result<Runtime<'a>, Error> {
        let order = self.plan(roots)?;
        let mut runtime = Runtime {
            values: HashMap::new(),
            stops: Vec::new(),
        };
        for name in order {
            let provider = self.providers.remove(&name).expect("validated provider");
            let deps = Dependencies {
                names: &provider.dependencies,
                values: &runtime.values,
            };
            let value = (provider.factory)(&deps).map_err(|source| Error::Start {
                name: name.clone(),
                source,
            })?;
            runtime.values.insert(name.clone(), value);
            runtime.stops.push((name, provider.stop));
        }
        Ok(runtime)
    }
}

/// Owns the started instances. External clones of shared handles may outlive it.
#[must_use = "dropping the runtime shuts down all started providers"]
pub struct Runtime<'a> {
    values: Values,
    stops: Vec<(String, Stop<'a>)>,
}

impl Runtime<'_> {
    /// Request the exact type returned by the factory, including any wrapper.
    pub fn get<T: Any>(&self, name: &str) -> Result<&T, Error> {
        lookup(&self.values, name)
    }

    /// Consume the runtime and stop in reverse startup order.
    pub fn shutdown(self) {
        drop(self);
    }
}

impl Drop for Runtime<'_> {
    fn drop(&mut self) {
        while let Some((name, stop)) = self.stops.pop() {
            stop(self.values.remove(&name).expect("started provider"));
        }
    }
}

#[cfg(test)]
mod tests;
