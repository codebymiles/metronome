#!/usr/bin/env python3
"""
Splunk streaming custom command: circulardispersion

Purpose
-------
This command adds a deterministic, circular max-dispersion group value to each
incoming Splunk event.

The intended use case is assigning sequential positions to a fixed-size circular
interval so that early assignments are spread as far apart as possible. For
example, for a 60-second interval, the generated sequence starts with values
such as 0, 30, 15, 45, ... rather than 0, 1, 2, 3, ... . The input slice value
is used as a modulo-normalised offset into that deterministic sequence.

Example SPL
-----------
    ... | circulardispersion interval=interval slice=slice output=minute_group

Input fields
------------
    interval
        Name of the input field containing the positive integer ring size /
        period, in seconds. The default field name is "interval".

    slice
        Name of the input field containing the zero-based offset into the
        deterministic dispersion sequence. For each distinct interval value,
        the command maintains an independent row counter and reads from
        sequence[(slice + counter) % interval]. The slice field is not modified.

Output fields
-------------
    minute_group
        Default output field. Contains the dispersed group number for the given
        interval and slice offset.

Cloud-safety / operational constraints
--------------------------------------
    - Optionally writes to Splunk's normal log directory for troubleshooting
    - No network access
    - No subprocesses
    - No external services
    - Uses Python standard library plus vendored splunklib only

Splunk command type
-------------------
This is implemented as a Splunk SDK v2 streaming command. The matching
commands.conf entry should define it as a streaming/chunked Python command.
"""

# heapq provides a binary min-heap. The dispersion algorithm stores negative
# scores in the heap so that the largest positive score is returned first.
import heapq

# logging writes debug information to Splunk's normal log directory so command
# startup, option parsing, per-record processing, and errors can be inspected.
import logging

# os and sys are used to discover the current Splunk app directory and add the
# app's vendored lib directory to Python's module search path.
import os
import sys

# re is used to validate SPL field names supplied through command options.
import re

# OrderedDict is used to implement a small least-recently-used cache. The typing
# imports document the expected data structures and help static checkers.
from collections import OrderedDict
from typing import Iterable, List, Tuple


# Resolve the root of the current Splunk app.
#
# Expected app layout:
#   $SPLUNK_HOME/etc/apps/<app_name>/bin/circulardispersion.py
#   $SPLUNK_HOME/etc/apps/<app_name>/lib/splunklib/...
#
# __file__ points to the current script in bin/, dirname(__file__) is bin/, and
# dirname(dirname(__file__)) is the app root.
APP_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Add the app-local lib directory before importing splunklib. This allows the
# command to use a vendored copy of the Splunk Python SDK instead of relying on a
# globally installed package.
LIB_DIR = os.path.join(APP_ROOT, "lib")
if LIB_DIR not in sys.path:
    sys.path.insert(0, LIB_DIR)


# Import the Splunk custom search command framework after sys.path has been
# adjusted. The noqa comment suppresses style warnings about imports not being at
# the absolute top of the file; this ordering is deliberate.
from splunklib.searchcommands import (  # noqa: E402
    Configuration,
    Option,
    StreamingCommand,
    dispatch,
)


def discover_splunk_home() -> str:
    """
    Return the most likely SPLUNK_HOME path.

    Splunk normally sets the SPLUNK_HOME environment variable when it starts
    scripted/custom commands. If it is absent, infer it from the app layout:

        $SPLUNK_HOME/etc/apps/<app_name>/bin/<script>.py

    APP_ROOT points to $SPLUNK_HOME/etc/apps/<app_name>, so moving three
    directories up gives $SPLUNK_HOME.
    """
    splunk_home = os.environ.get("SPLUNK_HOME")
    if splunk_home:
        return splunk_home

    return os.path.abspath(os.path.join(APP_ROOT, "..", "..", ".."))


SPLUNK_HOME = discover_splunk_home()
LOG_FILE = os.path.join(SPLUNK_HOME, "var", "log", "splunk", "circulardispersion.log")
LOGGER = logging.getLogger("circulardispersion")


LOG_LEVELS = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "off": None,
}


def parse_log_level(value) -> str:
    """
    Parse the optional SPL log_level argument.

    Valid values:
        debug
            Highest verbosity. Logs command lifecycle, cache behaviour, field
            parsing, per-record input/output details, and full tracebacks.

        info
            Default. Logs command lifecycle, selected options, summary counts,
            and errors. Avoids noisy per-record success logs.

        warning
            Logs warnings and errors only.

        off
            Disables all file logging for this command invocation.
    """
    normalized = str(value or "info").strip().lower()

    if normalized not in LOG_LEVELS:
        raise ValueError(
            f"invalid log_level value: {value!r}; "
            "expected debug, info, warning, or off"
        )

    return normalized


def configure_logging_for_level(log_level: str) -> None:
    """
    Configure file logging for the requested runtime verbosity level.

    This function is called from stream(), after the Splunk SDK has parsed SPL
    command options. It replaces the unconditional startup logger that records
    module_loaded and dispatch_start.

    log_level=off disables runtime logging after those unconditional startup
    messages have already been written.

    Logging must never be the reason the command fails. If the FileHandler cannot
    be created, the logger falls back to a NullHandler.
    """
    for handler in list(LOGGER.handlers):
        LOGGER.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    LOGGER.propagate = False

    if log_level == "off":
        LOGGER.disabled = True
        LOGGER.addHandler(logging.NullHandler())
        return

    LOGGER.disabled = False
    numeric_level = LOG_LEVELS[log_level]
    LOGGER.setLevel(numeric_level)

    try:
        handler = logging.FileHandler(LOG_FILE)
    except Exception:
        LOGGER.addHandler(logging.NullHandler())
        return

    handler.setLevel(numeric_level)
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s %(levelname)s pid=%(process)d %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S%z",
        )
    )
    LOGGER.addHandler(handler)


def configure_startup_logging() -> None:
    """
    Configure unconditional early startup logging.

    This runs before Splunk command options are available, so it intentionally
    ignores log_level. It exists only to capture very early failures such as SDK
    import/decorator/dispatch problems where stream() is never reached.
    """
    for handler in list(LOGGER.handlers):
        LOGGER.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    LOGGER.disabled = False
    LOGGER.propagate = False
    LOGGER.setLevel(logging.DEBUG)

    try:
        handler = logging.FileHandler(LOG_FILE)
    except Exception:
        LOGGER.addHandler(logging.NullHandler())
        return

    handler.setLevel(logging.DEBUG)
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s %(levelname)s pid=%(process)d %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S%z",
        )
    )
    LOGGER.addHandler(handler)


# Early startup logging is intentionally unconditional. The log_level SPL option
# is not available until stream() starts, but these lines are valuable when the
# command exits before Splunk's SDK dispatcher reaches stream(). Runtime logging
# is reconfigured in stream() and obeys log_level, including log_level=off.
configure_startup_logging()
LOGGER.debug(
    "module_loaded argv=%r executable=%r cwd=%r app_root=%r lib_dir=%r "
    "splunk_home=%r log_file=%r",
    sys.argv,
    sys.executable,
    os.getcwd(),
    APP_ROOT,
    LIB_DIR,
    SPLUNK_HOME,
    LOG_FILE,
)


# Safety bound for the interval value. This prevents a bad event from asking the
# command to generate an extremely large sequence and consuming excessive CPU or
# memory. 86,400 seconds is one day.
MAX_INTERVAL_SECONDS = 86400

# Maximum number of distinct interval sequences to retain in the process-local
# LRU cache. Each cached sequence is a list of integers with length equal to its
# interval value.
MAX_CACHE_INTERVALS = 128

# Conservative validation for field names passed as command options. This is not
# intended to model every possible Splunk field name; it is intended to reject
# values that could be accidental, malformed, or unsafe option input.
FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]*$")


class LruSequenceCache:
    """
    Small process-local LRU cache for generated dispersion sequences.

    Why a cache is useful
    ---------------------
    The circular max-dispersion sequence for a given interval is deterministic.
    If many events use interval=60, the sequence only needs to be generated once
    per command process and can then be reused.

    Important Splunk behaviour
    --------------------------
    Splunk may run multiple search command processes. This cache is therefore
    intentionally process-local and best-effort only. It is not shared between
    searches, peers, indexers, or search-head processes.
    """

    def __init__(self, max_items: int) -> None:
        # Maximum number of interval entries to retain.
        self.max_items = max_items

        # Maps interval -> generated sequence for that interval.
        # OrderedDict preserves insertion / access ordering, which lets us evict
        # the least recently used item when the cache grows beyond max_items.
        self._cache: "OrderedDict[int, List[int]]" = OrderedDict()

    def get(self, interval: int) -> List[int]:
        """
        Return the dispersion sequence for interval, generating it on cache miss.
        """
        sequence = self._cache.get(interval)

        if sequence is not None:
            # Mark this interval as most recently used.
            self._cache.move_to_end(interval)
            LOGGER.debug("cache_hit interval=%s sequence_length=%s", interval, len(sequence))
            return sequence

        LOGGER.debug("cache_miss interval=%s; generating sequence", interval)

        # Cache miss: generate the full deterministic sequence for the interval.
        sequence = list(circular_max_dispersion(interval))
        self._cache[interval] = sequence
        LOGGER.debug("cache_store interval=%s sequence_length=%s", interval, len(sequence))

        # Evict the least recently used interval if the cache is too large. In an
        # OrderedDict, last=False pops the oldest entry.
        if len(self._cache) > self.max_items:
            evicted_interval, evicted_sequence = self._cache.popitem(last=False)
            LOGGER.debug(
                "cache_evict interval=%s sequence_length=%s",
                evicted_interval,
                len(evicted_sequence),
            )

        return sequence


# Single cache instance used by all events handled by this Python process.
SEQUENCE_CACHE = LruSequenceCache(MAX_CACHE_INTERVALS)


def clockwise_distance(start: int, end: int, modulo: int) -> int:
    """
    Return clockwise distance from start to end on a modulo-sized ring.

    Example with modulo=60
    ----------------------
    start=50, end=10 gives (10 - 50) % 60 == 20.

    Special case
    ------------
    start == end normally gives distance 0. In this algorithm, start == end is
    also used to represent the initial full-ring gap before any non-zero points
    have been selected. In that case, the useful gap length is modulo, not 0.
    """
    distance = (end - start) % modulo
    return distance if distance != 0 else modulo


def best_candidate_in_gap(start: int, length: int, modulo: int) -> Tuple[int, int]:
    """
    Pick the best midpoint candidate inside a circular gap.

    Parameters
    ----------
    start
        The selected point at the clockwise start of the gap.

    length
        Clockwise length of the gap from start to its end point.

    modulo
        Ring size.

    Returns
    -------
    (score, candidate)
        score is the candidate's minimum distance to the two selected endpoints.
        A larger score means the candidate is farther away from its closest
        neighbour and is therefore better for max-min dispersion.

    Tie-break behaviour
    -------------------
    Odd-length gaps have two possible central points. The lower numeric point is
    chosen so output remains deterministic across Python versions and platforms.
    """
    # The best achievable minimum distance to either endpoint is half the gap,
    # rounded down for odd gap lengths.
    score = length // 2

    # First midpoint candidate.
    candidate_a = (start + length // 2) % modulo

    # Even gap lengths have a single integer midpoint in this representation.
    if length % 2 == 0:
        return score, candidate_a

    # Odd gap lengths have two equally good midpoint candidates.
    candidate_b = (start + (length + 1) // 2) % modulo
    return score, min(candidate_a, candidate_b)


def circular_max_dispersion(interval: int) -> Iterable[int]:
    """
    Generate a greedy max-min circular dispersion sequence.

    Algorithm summary
    -----------------
    1. Select 0 first.
    2. Treat the remaining ring as one gap from 0 clockwise back to 0.
    3. Repeatedly select the midpoint of the currently largest gap.
    4. Split that gap into two smaller gaps.
    5. Continue until interval points have been yielded.

    This is greedy, deterministic, and designed to maximise the minimum circular
    distance between earlier selected values as the sequence grows.

    Complexity
    ----------
    O(n log n) time due to heap push/pop operations.
    O(n) memory for the active gaps and generated sequence.
    """
    if interval < 1:
        raise ValueError("interval must be >= 1")

    # The sequence is anchored at zero for deterministic output.
    yield 0

    # interval=1 has only one valid point, 0.
    if interval == 1:
        return

    # Heap entries are tuples:
    #   (-score, candidate, start, end, length)
    #
    # heapq returns the smallest tuple, so -score makes a larger score sort
    # first. candidate is next in the tuple, giving deterministic lower-number
    # tie-breaking for equal scores.
    gaps = []

    def push_gap(start: int, end: int, length: int = None) -> None:
        """
        Add a selectable gap to the heap if it contains unselected points.
        """
        if length is None:
            length = clockwise_distance(start, end, interval)

        # If the endpoints are adjacent, there is no unselected integer point
        # inside the gap, so the gap cannot produce another candidate.
        if length <= 1:
            return

        score, candidate = best_candidate_in_gap(start, length, interval)

        # Store -score because heapq is a min-heap but the algorithm needs the
        # highest score first.
        heapq.heappush(gaps, (-score, candidate, start, end, length))

    # Initial full-ring gap from 0 clockwise back to 0.
    push_gap(0, 0, interval)

    # 0 was already yielded. Yield the remaining interval - 1 points.
    for _ in range(1, interval):
        # Pop the currently best gap candidate.
        _, candidate, start, end, _ = heapq.heappop(gaps)

        yield candidate

        # Split the selected gap into two gaps around the new candidate.
        left_length = (candidate - start) % interval
        right_length = (end - candidate) % interval

        push_gap(start, candidate, left_length)
        push_gap(candidate, end, right_length)


def parse_int(value, field_name: str) -> int:
    """
    Parse a Splunk field value as an integer.

    Accepted examples
    -----------------
    12      -> 12
    "12"    -> 12
    "12.0"  -> 12

    Rejected examples
    -----------------
    None / ""      -> missing field error
    "abc"          -> not numeric error
    "12.5"         -> not an integer error

    Notes
    -----
    Splunk field values often arrive as strings. This helper accepts both direct
    integer-like strings and float-formatted integer values, while rejecting true
    fractional values.
    """
    if value is None or value == "":
        raise ValueError(f"missing field '{field_name}'")

    try:
        # Fast path for ints and integer strings.
        return int(value)
    except (TypeError, ValueError):
        try:
            # Fallback for values such as "12.0".
            as_float = float(value)
        except (TypeError, ValueError):
            raise ValueError(f"field '{field_name}' is not numeric: {value!r}")

        if not as_float.is_integer():
            raise ValueError(f"field '{field_name}' is not an integer: {value!r}")

        return int(as_float)


def validate_field_name(name: str, option_name: str) -> None:
    """
    Validate an option value intended to be used as a Splunk field name.

    This protects against accidental invalid option values such as empty strings,
    whitespace, or punctuation-heavy names.
    """
    if not FIELD_NAME_RE.match(name):
        raise ValueError(f"invalid {option_name} field name: {name!r}")


# Declare this command to the Splunk SDK. The StreamingCommand base class and
# commands.conf define the command as streaming; avoid passing type="streaming"
# here because that can break SDK/chunked protocol setup on some versions.
@Configuration()
class CircularDispersionCommand(StreamingCommand):
    """
    Splunk SDK command class that transforms incoming events.

    SPL examples
    ------------
        ... | circulardispersion
        ... | circulardispersion interval=interval slice=slice output=minute_group
        ... | circulardispersion interval=period_seconds slice=bucket output=offset_seconds

    Option semantics
    ----------------
    interval, slice, and output are option values naming fields, not literal
    numeric values. For example:

        interval=period_seconds

    means "read the interval from the event field named period_seconds".
    """

    # Name of the input field containing the interval/ring size.
    interval = Option(
        doc="Input field containing the interval/ring size in seconds. Default: interval",
        require=False,
        default="interval",
    )

    # Name of the input field containing the zero-based offset into the
    # dispersion sequence. This field is read but never modified. Each distinct
    # interval still has an independent row counter: interval=10 advances
    # separately from interval=6, and the effective sequence index is
    # (slice_offset + interval_counter) % interval.
    slice = Option(
        doc=(
            "Input field containing the zero-based dispersion sequence offset. "
            "Default: slice"
        ),
        require=False,
        default="slice",
    )

    # Name of the output field to write.
    output = Option(
        doc="Output field to write. Default: minute_group",
        require=False,
        default="minute_group",
    )

    # Controls per-record error handling:
    #   skip -> drop events that cannot be processed
    #   fail -> raise the error and let Splunk report command failure
    #
    # No per-record error field is written because minute_group is the only
    # field this command should add to successful output.
    errors = Option(
        doc="Error handling mode: skip or fail. Default: skip",
        require=False,
        default="skip",
    )

    # Controls file logging verbosity for troubleshooting.
    #   debug   -> lifecycle, cache, option, and per-record diagnostics
    #   info    -> lifecycle, configuration, summary, and errors
    #   warning -> warnings and errors only
    #   off     -> no file logging
    log_level = Option(
        doc="Logging level: debug, info, warning, or off. Default: info",
        require=False,
        default="info",
    )

    def stream(self, records):
        """
        Process incoming Splunk result records.

        Splunk passes records as dictionaries. This generator yields transformed
        dictionaries back to Splunk.
        """
        # Configure logging as early as possible in stream() because this is the
        # first point where the Splunk SDK has made command options available.
        requested_log_level = parse_log_level(self.log_level)
        configure_logging_for_level(requested_log_level)

        # Convert option values to strings. Splunk SDK Option objects generally
        # provide strings, but explicit conversion avoids surprises.
        interval_field = str(self.interval)
        slice_field = str(self.slice)
        output_field = str(self.output)
        error_mode = str(self.errors).lower()

        LOGGER.info(
            "stream_start log_level=%r interval_field=%r slice_field=%r "
            "output_field=%r error_mode=%r",
            requested_log_level,
            interval_field,
            slice_field,
            output_field,
            error_mode,
        )
        LOGGER.debug(
            "runtime_context argv=%r executable=%r cwd=%r app_root=%r lib_dir=%r "
            "splunk_home=%r log_file=%r",
            sys.argv,
            sys.executable,
            os.getcwd(),
            APP_ROOT,
            LIB_DIR,
            SPLUNK_HOME,
            LOG_FILE,
        )

        # Validate option-provided field names once before processing records.
        # These exceptions are command-level errors and can make Splunk report a
        # non-zero return code if the options are invalid.
        validate_field_name(interval_field, "interval")
        validate_field_name(slice_field, "slice")
        validate_field_name(output_field, "output")

        if error_mode not in ("skip", "fail"):
            LOGGER.warning("invalid_error_mode error_mode=%r", error_mode)
            raise ValueError("errors must be either 'skip' or 'fail'")

        LOGGER.info("stream_options_validated")

        record_count = 0
        error_count = 0
        skipped_count = 0

        # Per-command invocation counters keyed by interval value. This gives
        # every distinct interval its own independent monotonically increasing
        # row counter. The input slice field is an offset into the deterministic
        # sequence, not an output counter.
        #
        # Example event order with slice offset 3:
        #   interval=10 -> sequence index 3
        #   interval=10 -> sequence index 4
        #   interval=6  -> sequence index 3 % 6
        #   interval=10 -> sequence index 5
        #   interval=6  -> sequence index 4 % 6
        #
        # This state is intentionally in-memory and per-process. For consistent
        # global ordering, keep the command local to the search head while using
        # it with ordered/generated events.
        interval_slice_counts = {}

        for record in records:
            record_count += 1
            LOGGER.debug("record_start record_number=%s record=%r", record_count, record)

            try:
                # Read and parse the interval and slice offset values from the
                # current event. record.get(...) returns None if a field is
                # missing, which parse_int converts into a clear per-record
                # error. The slice field is read-only and is not overwritten.
                interval_raw = record.get(interval_field)
                slice_raw = record.get(slice_field)
                LOGGER.debug(
                    "record_values_raw record_number=%s interval_field=%r "
                    "interval_raw=%r slice_field=%r slice_raw=%r",
                    record_count,
                    interval_field,
                    interval_raw,
                    slice_field,
                    slice_raw,
                )

                interval_value = parse_int(interval_raw, interval_field)
                slice_offset = parse_int(slice_raw, slice_field)
                LOGGER.debug(
                    "record_values_parsed record_number=%s interval_value=%s "
                    "slice_offset=%s",
                    record_count,
                    interval_value,
                    slice_offset,
                )

                # interval must be positive because it defines the ring size.
                if interval_value < 1:
                    raise ValueError(
                        f"field '{interval_field}' must be >= 1: {interval_value}"
                    )

                # Bound interval to limit memory and CPU consumption.
                if interval_value > MAX_INTERVAL_SECONDS:
                    raise ValueError(
                        f"field '{interval_field}' exceeds maximum "
                        f"{MAX_INTERVAL_SECONDS}: {interval_value}"
                    )

                # Generate the next row counter for this interval value. Counters
                # are independent per interval, so a change from interval=10 to
                # interval=6 does not carry the count across.
                interval_counter = interval_slice_counts.get(interval_value, 0)
                interval_slice_counts[interval_value] = interval_counter + 1
                LOGGER.debug(
                    "record_counter_generated record_number=%s interval_value=%s "
                    "slice_offset=%s interval_counter=%s next_interval_counter=%s "
                    "all_interval_counts=%r",
                    record_count,
                    interval_value,
                    slice_offset,
                    interval_counter,
                    interval_slice_counts[interval_value],
                    interval_slice_counts,
                )

                # Get the cached sequence for this interval, generating it on
                # first use in this process.
                sequence = SEQUENCE_CACHE.get(interval_value)

                # Use the input slice value as the starting offset into the
                # dispersion sequence, then advance one position per row for
                # this interval. Only the configured output field is written.
                effective_slice = (slice_offset + interval_counter) % interval_value

                record[output_field] = sequence[effective_slice]
                LOGGER.debug(
                    "record_success record_number=%s interval_value=%s "
                    "slice_offset=%s interval_counter=%s effective_slice=%s "
                    "output_field=%r output_value=%s record=%r",
                    record_count,
                    interval_value,
                    slice_offset,
                    interval_counter,
                    effective_slice,
                    output_field,
                    record[output_field],
                    record,
                )

                yield record

            except Exception as exc:
                # Per-record error handling. With errors=skip, the bad event is
                # dropped without adding any output fields. With errors=fail,
                # the exception is raised after being logged.
                error_count += 1
                if LOGGER.isEnabledFor(logging.DEBUG):
                    LOGGER.exception(
                        "record_error record_number=%s error_mode=%r error=%s record=%r",
                        record_count,
                        error_mode,
                        exc,
                        record,
                    )
                else:
                    LOGGER.exception(
                        "record_error record_number=%s error_mode=%r error=%s",
                        record_count,
                        error_mode,
                        exc,
                    )

                if error_mode == "fail":
                    raise

                skipped_count += 1
                LOGGER.debug("record_skipped record_number=%s", record_count)
                continue

        LOGGER.info(
            "stream_end records_seen=%s errors=%s skipped=%s distinct_intervals=%s "
            "interval_counts=%r",
            record_count,
            error_count,
            skipped_count,
            len(interval_slice_counts),
            interval_slice_counts,
        )


# Hand control to the Splunk SDK dispatcher. This must run when Splunk invokes
# the script as an external search command. The dispatcher parses the Splunk
# chunked protocol, instantiates the command class, and connects stdin/stdout.
#
# dispatch_start is logged unconditionally because it helps diagnose failures
# that occur before stream() can parse log_level. Runtime logging still obeys the
# requested log_level after stream() begins.
if __name__ == "__main__":
    try:
        LOGGER.debug(
            "dispatch_start argv=%r executable=%r cwd=%r",
            sys.argv,
            sys.executable,
            os.getcwd(),
        )

        dispatch(CircularDispersionCommand, sys.argv, sys.stdin, sys.stdout, __name__)

        LOGGER.debug("dispatch_end")

    except Exception:
        LOGGER.exception("dispatch_failed")
        raise
