from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import argparse
from pathlib import Path
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
import typing
import subprocess
import os
import shutil
import time
import random
import hashlib

TEMP_DIR = Path(__file__).parent / ".temp"


def compute_file_hash(target: Path) -> str:
    hasher = hashlib.sha256()
    with target.open("rb") as f:
        while chunk := f.read(8192):
            hasher.update(chunk)
    return hasher.hexdigest()


class FileType(ABC):

    name: str

    def __init__(self, type_name: str):
        self.name = type_name

    @abstractmethod
    def match(self, target: Path) -> bool:
        raise NotImplementedError()


class FileTypeByExtension(FileType):

    extensions: set[str]

    def __init__(self, type_name: str, extensions: list[str]):
        super().__init__(type_name)
        self.extensions = set(extensions)

    def match(self, target: Path) -> bool:
        return target.suffix.lower() in self.extensions


TYPE_LIST = [
    FileTypeByExtension("C++ Source", [".cpp", ".cxx", ".cc", ".hpp", ".hxx", ".hh"]),
    FileTypeByExtension("C Source", [".c", ".h"]),
    FileTypeByExtension("Preprocessed Source", [".i"]),
    FileTypeByExtension("Assembly Source", [".s"]),
    FileTypeByExtension("Object File", [".o"]),
    FileTypeByExtension("Executable", [".exe"]),
]


@dataclass
class HandleTarget:
    type: FileType
    path: Path
    original_path: Path
    hash: str | None = None


class _RawHandler(typing.Protocol):
    def handle(self, src: HandleTarget, dest: HandleTarget) -> None:
        raise NotImplementedError()


class CallableRawHandler(_RawHandler):
    def __init__(self, func: typing.Callable[[HandleTarget, HandleTarget], None]):
        self.func = func

    def handle(self, src: HandleTarget, dest: HandleTarget) -> None:
        return self.func(src, dest)


class StaticRawHandler(_RawHandler):
    target: Path

    def __init__(self, target: Path):
        self.target = target

    def handle(self, src: HandleTarget, dest: HandleTarget) -> None:
        shutil.copy2(self.target, dest.path)


@dataclass
class History:
    uid: str
    src: HandleTarget
    dest: HandleTarget


HISTORY_LIST: dict[str, dict[Path, History]] = {}


class Handler(ABC):
    @abstractmethod
    def verify(self, src: HandleTarget, dest: HandleTarget) -> None | _RawHandler:
        raise NotImplementedError()


class GCCHandler(Handler):
    step: list[list[str]] = [
        ["C Source", "C++ Source"],
        ["Preprocessed Source"],
        ["Assembly Source"],
        ["Object File"],
        ["Executable"],
    ]

    @staticmethod
    def callGcc(args: list[str]) -> None:
        subprocess.run(["g++"] + args, check=True)

    @staticmethod
    def to_preprocessed(src: HandleTarget, dest: HandleTarget) -> None:
        GCCHandler.callGcc(["-E", str(src.path), "-o", str(dest.path)])

    @staticmethod
    def to_assembly(src: HandleTarget, dest: HandleTarget) -> None:
        GCCHandler.callGcc(["-S", str(src.path), "-o", str(dest.path)])

    @staticmethod
    def to_object(src: HandleTarget, dest: HandleTarget) -> None:
        GCCHandler.callGcc(["-c", str(src.path), "-o", str(dest.path)])

    @staticmethod
    def to_executable(src: HandleTarget, dest: HandleTarget) -> None:
        GCCHandler.callGcc([str(src.path), "-o", str(dest.path)])

    def verify(self, src: HandleTarget, dest: HandleTarget) -> None | _RawHandler:
        src_index = -1
        dest_index = -1
        for i, step_types in enumerate(self.step):
            if src.type.name in step_types:
                src_index = i
            if dest.type.name in step_types:
                dest_index = i
        if src_index == -1 or dest_index == -1:
            return None
        if src_index >= dest_index:
            return None
        match dest_index:
            case 1:
                return CallableRawHandler(self.to_preprocessed)
            case 2:
                return CallableRawHandler(self.to_assembly)
            case 3:
                return CallableRawHandler(self.to_object)
            case 4:
                return CallableRawHandler(self.to_executable)
            case _:
                return None


class HistoryHandler(Handler):
    def _verify_recursive(
        self, src: HandleTarget, dest: HandleTarget, visited: set[tuple[Path, str]]
    ) -> StaticRawHandler | None:
        if src.hash is None:
            return None
        if src.hash not in HISTORY_LIST:
            return None
        canbe = [
            i
            for i in HISTORY_LIST.get(src.hash, {}).values()
            if (i.src.original_path, i.src.hash) not in visited
        ]
        for history in canbe:
            if history.src.original_path == dest.original_path:
                return StaticRawHandler(history.src.path)
        for history in canbe:
            if history.src.hash is None:
                continue
            visited |= {(history.src.original_path, history.src.hash)}
            res = self._verify_recursive(history.src, dest, visited=visited)
            if res is not None:
                return res
        return None

    def verify(self, src: HandleTarget, dest: HandleTarget) -> None | _RawHandler:
        return self._verify_recursive(src, dest, set())


HANDLER_LIST: list[Handler] = [
    HistoryHandler(),
    GCCHandler(),
]


def identify_file_type(path: Path) -> FileType | None:
    for file_type in TYPE_LIST:
        if file_type.match(path):
            return file_type
    return None


def process_rename(src_path: Path, dest_path: Path) -> None:
    src_type = identify_file_type(src_path)
    dest_type = identify_file_type(dest_path)

    if src_type is None or dest_type is None:
        print(f"Unrecognized file type for {src_path} or {dest_path}. Skipping.")
        return
    uid = (
        str(round(time.time(), 6))
        + "_"
        + src_path.name
        + "_"
        + str(random.randint(0, 100000))
    )
    src_temp_path = TEMP_DIR / f"{uid}_src{src_path.suffix}"
    dest_temp_path = TEMP_DIR / f"{uid}_dest{dest_path.suffix}"

    shutil.copy2(dest_path, src_temp_path)

    src_target = HandleTarget(
        type=src_type,
        path=src_temp_path,
        original_path=src_path,
        hash=compute_file_hash(src_temp_path),
    )
    dest_target = HandleTarget(
        type=dest_type, path=dest_temp_path, original_path=dest_path
    )
    res: _RawHandler | None = None
    for handler in HANDLER_LIST:
        res = handler.verify(  # pylint: disable=assignment-from-none
            src_target, dest_target
        )
        if res is not None:
            break
    if res is None:
        print(f"No handler found for {src_path} or {dest_path}. Skipping.")
        return
    try:
        res.handle(src_target, dest_target)

    except Exception as e:  # pylint: disable=broad-except
        print(f"Error handling {src_path} to {dest_path}: {e.__class__.__name__}: {e}")
        return

    if dest_temp_path.exists():
        dest_target.hash = compute_file_hash(dest_temp_path)
        shutil.copy2(dest_temp_path, dest_path)

        if dest_target.hash not in HISTORY_LIST:
            HISTORY_LIST[dest_target.hash] = {}

        HISTORY_LIST[dest_target.hash][src_target.original_path] = History(
            uid=uid, src=src_target, dest=dest_target
        )
        print(f"File {src_path} renamed to {dest_path}")
    else:
        print(f"There was no output generated for {dest_path}. Skipping.")


class RenameEventHandler(FileSystemEventHandler):
    def on_moved(self, event):
        if event.is_directory:
            return
        src = Path(str(event.src_path))
        dest = Path(str(event.dest_path))
        if src.parent != dest.parent:
            return
        print(f"File renamed: {src} -> {dest}")
        process_rename(src, dest)


def main():
    parser = argparse.ArgumentParser(
        description="Monitor file rename events in a directory"
    )
    parser.add_argument("path", type=str, help="Directory path to monitor")
    parser.add_argument(
        "--recursive",
        "-r",
        action="store_true",
        help="Recursively monitor subdirectories",
    )
    args = parser.parse_args()

    path = Path(args.path)
    if not path.exists():
        print(f"Path {path} does not exist.")
        return
    if not path.is_dir():
        print(f"Path {path} is not a directory.")
        return

    path = path.absolute()
    _main(path, args.recursive)


def _main(path: Path, recursive: bool):
    print(f"Start monitoring directory: {path}, recursive: {recursive}")
    print("Press Ctrl+C to stop monitoring...")

    event_handler = RenameEventHandler()

    observer = Observer()
    observer.schedule(event_handler, str(path), recursive=recursive)

    try:
        observer.start()

        while True:
            time.sleep(1)

    except BaseException as e:
        print(f"Error: {e.__class__.__name__}: {e}")
        observer.stop()

    observer.join()
    print("Monitoring stopped.")


if __name__ == "__main__":
    _main(Path("E:\\production\\temp\\c加加第一课").absolute(), False)
