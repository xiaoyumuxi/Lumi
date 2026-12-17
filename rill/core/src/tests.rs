use super::*;
use std::{cell::RefCell, rc::Rc};

#[test]
fn selected_instances_are_shared_and_checked() {
    let mut registry = Registry::new();
    let value = String::from("owned");
    registry
        .register("shared", &[], move |_| Ok(Rc::new(value)))
        .unwrap();
    registry
        .register("consumer", &["shared"], |deps| {
            Ok(Rc::clone(deps.get::<Rc<String>>("shared")?))
        })
        .unwrap();
    registry
        .register("unused", &["missing"], |_| -> Result<(), FactoryError> {
            panic!("unselected factory")
        })
        .unwrap();
    registry
        .register("other", &[], |deps| {
            assert!(matches!(
                deps.get::<Rc<String>>("shared"),
                Err(Error::Undeclared(_))
            ));
            Ok(())
        })
        .unwrap();
    let runtime = registry.start(&["consumer", "other"]).unwrap();
    let value = runtime.get::<Rc<String>>("shared").unwrap();
    assert!(Rc::ptr_eq(value, runtime.get("consumer").unwrap()));
    assert!(matches!(
        runtime.get::<String>("shared"),
        Err(Error::TypeMismatch { .. })
    ));
    assert!(matches!(
        runtime.get::<()>("unused"),
        Err(Error::Missing(_))
    ));
}

#[test]
fn rejects_duplicates_without_replacing_the_original() {
    let mut registry = Registry::new();
    registry.register("a", &[], |_| Ok(1)).unwrap();
    assert!(matches!(
        registry.register("a", &[], |_| Ok(2)),
        Err(Error::Duplicate(_))
    ));
    let runtime = registry.start(&["a"]).unwrap();
    assert_eq!(*runtime.get::<i32>("a").unwrap(), 1);
}

#[test]
fn validates_all_roots_before_start() {
    let mut registry = Registry::new();
    registry
        .register("first", &[], |_| -> Result<(), FactoryError> {
            panic!("premature start")
        })
        .unwrap();
    registry.register("a", &["b"], |_| Ok(())).unwrap();
    registry.register("b", &["a"], |_| Ok(())).unwrap();
    registry.register("bad", &["absent"], |_| Ok(())).unwrap();
    assert!(matches!(registry.plan(&["a"]), Err(Error::Cycle(path)) if path == ["a", "b", "a"]));
    assert!(
        matches!(registry.start(&["first", "bad"]), Err(Error::Missing(name)) if name == "absent")
    );
}

fn graph(events: &RefCell<Vec<String>>) -> Registry<'_> {
    let mut registry = Registry::new();
    for (name, deps) in [("base", &[][..]), ("left", &["base"]), ("right", &["base"])] {
        registry
            .register_with_stop(
                name,
                deps,
                move |_| {
                    events.borrow_mut().push(format!("+{name}"));
                    Ok(name)
                },
                |value| events.borrow_mut().push(format!("-{value}")),
            )
            .unwrap();
    }
    registry
}

#[test]
fn empty_selection_starts_nothing() {
    let events = RefCell::default();
    graph(&events).start(&[]).unwrap().shutdown();
    assert!(events.borrow().is_empty());
}

#[test]
fn shared_dependencies_start_once_and_stop_last() {
    for explicit in [true, false] {
        let events = RefCell::default();
        let runtime = graph(&events).start(&["left", "right", "left"]).unwrap();
        assert_eq!(*events.borrow(), ["+base", "+left", "+right"]);
        if explicit {
            runtime.shutdown();
        } else {
            drop(runtime);
        }
        assert_eq!(
            *events.borrow(),
            ["+base", "+left", "+right", "-right", "-left", "-base"]
        );
    }
}

#[test]
fn failed_start_rolls_back_only_successful_factories() {
    let events = RefCell::default();
    let mut registry = graph(&events);
    registry
        .register_with_stop(
            "bad",
            &["left"],
            |_| Err("broken".into()),
            |_: ()| panic!("not started"),
        )
        .unwrap();
    assert!(
        matches!(registry.start(&["bad", "right"]), Err(Error::Start { name, source }) if name == "bad" && source.to_string() == "broken")
    );
    assert_eq!(*events.borrow(), ["+base", "+left", "-left", "-base"]);
}
