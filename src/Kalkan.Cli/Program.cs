using System.Text;
using Kalkan.Cli;
using Kalkan.Cli.Infrastructure;
using Kalkan.Runtime;

// Türkçe karakterlerin konsolda doğru görünmesi için.
Console.OutputEncoding = Encoding.UTF8;

return await KalkanCli.RunAsync(args, CliContext.CreateDefault());
