"""Internal helpers for enforcing frozen dataclass field immutability."""
from __future__ import annotations

import dataclasses
import functools
import threading
import weakref
from typing import Any, Dict, Type, TypeVar

_T = TypeVar("_T")


def _rebuild_hardened(cls: Type[_T], values: tuple) -> _T:
    return cls(*values)


def harden_frozen_dataclass(cls: Type[_T]) -> Type[_T]:
    """Block object.__setattr__ writes to declared fields of a frozen dataclass.

    Field values live in a weakly reclaimed external registry. Construction is
    recorded there as well, so an attacker cannot enable mutation by adding a
    marker attribute to the instance with object.__setattr__.
    """

    original_init = cls.__init__
    field_names = tuple(field.name for field in dataclasses.fields(cls))
    values_by_id: Dict[int, Dict[str, Any]] = {}
    # Construction state belongs to one thread. A shared list would let another
    # thread's constructor pop this instance's id while it is still being built.
    construction = threading.local()

    def initializing_ids() -> list:
        ids = getattr(construction, "ids", None)
        if ids is None:
            ids = construction.ids = []
        return ids

    def storage_for(instance: Any) -> Dict[str, Any]:
        object_id = id(instance)
        values = values_by_id.get(object_id)
        if values is None:
            values = {}
            values_by_id[object_id] = values

            def drop_finalizer(object_id: int = object_id) -> None:
                values_by_id.pop(object_id, None)

            weakref.finalize(instance, drop_finalizer)
        return values

    for field_name in field_names:
        def getter(self: Any, field_name: str = field_name) -> Any:
            try:
                return values_by_id[id(self)][field_name]
            except KeyError:
                raise AttributeError(field_name)

        def setter(self: Any, value: Any, field_name: str = field_name) -> None:
            if id(self) in initializing_ids():
                storage_for(self)[field_name] = value
                return
            raise dataclasses.FrozenInstanceError("cannot assign to field " + repr(field_name))

        setattr(cls, field_name, property(getter, setter))

    @functools.wraps(original_init)
    def guarded_init(self: Any, *args: Any, **kwargs: Any) -> None:
        ids = initializing_ids()
        ids.append(id(self))
        try:
            original_init(self, *args, **kwargs)
        finally:
            ids.pop()

    def hardened_copy(self: Any) -> Any:
        return self

    def hardened_deepcopy(self: Any, memo: Dict[int, Any]) -> Any:
        return self

    def hardened_reduce_ex(self: Any, protocol: int) -> tuple:
        values = []
        for field_name in field_names:
            value = getattr(self, field_name)
            if field_name == "details":
                value = dict(value)
            values.append(value)
        return (_rebuild_hardened, (cls, tuple(values)))

    cls.__init__ = guarded_init
    cls.__copy__ = hardened_copy
    cls.__deepcopy__ = hardened_deepcopy
    cls.__reduce_ex__ = hardened_reduce_ex
    return cls
