using BenchmarkDotNet.Running;

// Run all benchmarks:     dotnet run -c Release
// Run a specific class:   dotnet run -c Release -- --filter *RuleMatching*
// Quick smoke-test:       dotnet run -c Release -- --job short
BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
