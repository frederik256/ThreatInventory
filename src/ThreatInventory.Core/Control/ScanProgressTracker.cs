namespace ThreatInventory.Core.Control;

public sealed record ScanPhaseProgress(string Name, string Unit, int Processed = 0, int? Total = null,
    string State = "pending");

public sealed record ScanProgressSnapshot(Guid Id, string Target, string State, DateTimeOffset? StartedAtUtc,
    double ElapsedSeconds, ScanPhaseProgress[] Phases);

public sealed class ScanProgressTracker(TimeProvider clock)
{
    private const int HistoryLimit = 64;
    private readonly object _gate = new();
    private readonly Dictionary<Guid, Run> _active = [];
    private readonly Queue<ScanProgressSnapshot> _history = new();

    internal Run QueueDiscovery() => Queue("discovery",
        [new("Collect registered applications", "collectors"), new("Scan filesystem", "files"),
            new("Save inventory", "updates")]);

    internal Run QueueIntelligence() => Queue("intel",
        [new("Load inventory", "loads"), new("Refresh intelligence feeds", "feeds"),
            new("Save findings", "updates")]);

    internal ScanProgressSnapshot[] Activity()
    {
        lock (_gate)
            return _active.Values.Select(run => run.Snapshot()).ToArray();
    }

    internal ScanProgressSnapshot[] Find(Guid[] ids)
    {
        lock (_gate)
            return _active.Values.Where(run => ids.Contains(run.Id)).Select(run => run.Snapshot())
                .Concat(_history.Where(snapshot => ids.Contains(snapshot.Id))).ToArray();
    }

    private Run Queue(string target, ScanPhaseProgress[] phases)
    {
        lock (_gate)
        {
            var run = new Run(this, target, phases);
            _active.Add(run.Id, run);
            return run;
        }
    }

    internal sealed class Run(ScanProgressTracker tracker, string target, ScanPhaseProgress[] phases)
    {
        private DateTimeOffset? _startedAt;
        private long _startedTimestamp;
        private string _state = "queued";
        private readonly int[] _processed = new int[phases.Length];
        public Guid Id { get; } = Guid.NewGuid();

        internal async Task ExecuteAsync(Func<Task> execute, CancellationToken token)
        {
            Start();
            var state = "failed";
            try
            {
                await execute().ConfigureAwait(false);
                state = "completed";
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                state = "cancelled";
                throw;
            }
            finally { Finish(state); }
        }

        private void Start()
        {
            lock (tracker._gate)
            {
                _startedAt = tracker.Clock.GetUtcNow();
                _startedTimestamp = tracker.Clock.GetTimestamp();
                _state = "running";
            }
        }

        internal void StartPhase(int index, int? total, string? unit = null)
        {
            lock (tracker._gate)
                phases[index] = phases[index] with { State = "running", Total = total, Unit = unit ?? phases[index].Unit };
        }

        internal void Advance(int index) => Interlocked.Increment(ref _processed[index]);

        internal void CompletePhase(int index)
        {
            lock (tracker._gate)
            {
                if (phases[index].Total is { } total)
                    Volatile.Write(ref _processed[index], total);
                phases[index] = phases[index] with { State = "completed" };
            }
        }

        internal void SkipPhase(int index)
        {
            lock (tracker._gate)
                phases[index] = phases[index] with { State = "skipped" };
        }

        internal void Finish(string state)
        {
            lock (tracker._gate)
            {
                _state = state;
                for (var i = 0; i < phases.Length; i++)
                {
                    if (phases[i].State == "running")
                        phases[i] = phases[i] with { State = state };
                    else if (phases[i].State == "pending")
                        phases[i] = phases[i] with { State = "skipped" };
                }
                tracker._active.Remove(Id);
                tracker._history.Enqueue(Snapshot());
                if (tracker._history.Count > HistoryLimit)
                    tracker._history.Dequeue();
            }
        }

        internal ScanProgressSnapshot Snapshot() => new(Id, target, _state, _startedAt,
            _startedAt is null ? 0 : tracker.Clock.GetElapsedTime(_startedTimestamp).TotalSeconds,
            phases.Select((phase, index) => phase with { Processed = Volatile.Read(ref _processed[index]) }).ToArray());
    }

    private TimeProvider Clock => clock;
}
