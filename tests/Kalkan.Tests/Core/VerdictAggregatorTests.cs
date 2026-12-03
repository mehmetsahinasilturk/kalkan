using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Scanning;

namespace Kalkan.Tests.Core;

public sealed class VerdictAggregatorTests
{
    private const int Threshold = 60;

    private static EngineFinding F(string engine, EngineResult result) => new(engine, result);

    [Fact]
    public void No_findings_is_clean()
        => VerdictAggregator.Aggregate([], Threshold).ShouldBe(Verdict.Clean);

    [Fact]
    public void Any_detection_is_malicious_even_if_other_engines_failed()
        => VerdictAggregator.Aggregate(
            [F("A", EngineResult.Failed("x")), F("B", EngineResult.Detected("Bad", Severity.High))],
            Threshold).ShouldBe(Verdict.Malicious);

    [Fact]
    public void Suspicious_scores_are_summed_against_threshold()
    {
        VerdictAggregator.Aggregate(
            [F("A", EngineResult.Suspicious(30, ["x"])), F("B", EngineResult.Suspicious(29, ["y"]))],
            Threshold).ShouldBe(Verdict.Clean);

        VerdictAggregator.Aggregate(
            [F("A", EngineResult.Suspicious(30, ["x"])), F("B", EngineResult.Suspicious(30, ["y"]))],
            Threshold).ShouldBe(Verdict.Suspicious);
    }

    [Fact]
    public void All_engines_failed_is_error()
        => VerdictAggregator.Aggregate([F("A", EngineResult.Failed("x")), F("B", EngineResult.Failed("y"))], Threshold)
            .ShouldBe(Verdict.Error);

    [Fact]
    public void Partial_failure_with_a_clean_engine_is_clean()
        => VerdictAggregator.Aggregate([F("A", EngineResult.Failed("x")), F("B", EngineResult.Clean)], Threshold)
            .ShouldBe(Verdict.Clean);

    [Fact]
    public void Not_scanned_counts_neither_as_success_nor_failure()
    {
        VerdictAggregator.Aggregate([F("A", EngineResult.Failed("x")), F("B", EngineResult.NotScanned("büyük"))], Threshold)
            .ShouldBe(Verdict.Error);
        VerdictAggregator.Aggregate([F("A", EngineResult.Clean), F("B", EngineResult.NotScanned("büyük"))], Threshold)
            .ShouldBe(Verdict.Clean);
    }
}
