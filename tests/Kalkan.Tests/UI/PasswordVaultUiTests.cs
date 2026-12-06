using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using Kalkan.Core.Scanning;
using Kalkan.Runtime.Ipc;
using Kalkan.Storage.Quarantine;
using Kalkan.Tests.TestSupport;
using Kalkan.UI;
using Kalkan.UI.Services;
using Kalkan.UI.ViewModels;

namespace Kalkan.Tests.UI;

public sealed class PasswordVaultUiTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        public List<Uri> RequestedUris { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri is not null)
            {
                RequestedUris.Add(request.RequestUri);
            }

            return Task.FromResult(responder(request));
        }
    }

    private sealed class DummyGateway : IServiceGateway
    {
        public Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken)
            => Task.FromResult(IpcResponse.Success());
    }

    private sealed class DummyScanRunner : IScanRunner
    {
        public Task<ScanSummary> RunAsync(IReadOnlyList<string> paths, IProgress<ScanProgress> progress, CancellationToken cancellationToken)
            => Task.FromResult(new ScanSummary(DateTimeOffset.UtcNow, TimeSpan.Zero, 0, 0, 0, 0, [], [], 0, false));
    }

    private sealed class DummyQuarantine : IQuarantineService
    {
        public IReadOnlyList<QuarantineItem> List() => [];

        public Task<QuarantineItem> QuarantineAsync(FileScanResult threat, CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public Task<string> RestoreAsync(string id, CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public void Delete(string id)
        {
        }
    }

    [Fact]
    public void Local_vault_encrypts_entries_with_aes_gcm_and_rejects_wrong_master_password()
    {
        var paths = new AppPaths(Path.Combine(_temp.Path, "home"));
        using (var vault = new LocalPasswordVaultService(paths))
        {
            vault.VaultExists.ShouldBeFalse();
            Should.Throw<ArgumentException>(() => vault.CreateVault("kisa"));

            vault.CreateVault("CokGucluAnaParola!2026");
            vault.IsUnlocked.ShouldBeTrue();

            PasswordEntryItem saved = vault.SaveEntry(new PasswordEntryItem(
                string.Empty, "Borsa Hesabı", "mehmet@ornek.com", "GizliParola987!", "https://ornek.com", "2FA açık", DateTimeOffset.UtcNow));
            saved.Id.ShouldNotBeNullOrWhiteSpace();
            vault.Lock();
            vault.IsUnlocked.ShouldBeFalse();
        }

        // Diskteki dosya şifreli olmalı; düz metin parola içermemeli.
        string rawFile = File.ReadAllText(Path.Combine(paths.Root, "vault", "passwords.kalkan"), Encoding.Latin1);
        rawFile.ShouldNotContain("GizliParola987!");
        rawFile.ShouldNotContain("Borsa Hesabı");

        using (var reopened = new LocalPasswordVaultService(paths))
        {
            reopened.VaultExists.ShouldBeTrue();
            reopened.Unlock("YanlisParola123").ShouldBeFalse();
            reopened.Unlock("CokGucluAnaParola!2026").ShouldBeTrue();

            IReadOnlyList<PasswordEntryItem> items = reopened.GetEntries();
            items.Count.ShouldBe(1);
            items[0].Title.ShouldBe("Borsa Hesabı");
            items[0].Password.ShouldBe("GizliParola987!");

            reopened.DeleteEntry(items[0].Id);
            reopened.GetEntries().ShouldBeEmpty();
        }
    }

    [Fact]
    public async Task Hibp_k_anonymity_sends_only_first_five_sha1_chars_and_parses_count()
    {
        const string leakedPassword = "password123";
#pragma warning disable CA5350
        string fullSha1 = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(leakedPassword)));
#pragma warning restore CA5350
        string prefix = fullSha1[..5];
        string suffix = fullSha1[5..];

        using var handler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent($"00000000000000000000000000000000000:2\r\n{suffix}:142500\r\n"),
        });

        using var vault = new LocalPasswordVaultService(new AppPaths(Path.Combine(_temp.Path, "hibp")), handler);
        BreachCheckResult hit = await vault.CheckPasswordBreachAsync(leakedPassword, TestContext.Current.CancellationToken);

        hit.IsPwned.ShouldBeTrue();
        hit.Count.ShouldBe(142500);
        handler.RequestedUris.Single().AbsoluteUri.ShouldBe($"https://api.pwnedpasswords.com/range/{prefix}");
        handler.RequestedUris.Single().AbsoluteUri.ShouldNotContain(suffix);
    }

    [Fact]
    public async Task Password_viewmodel_handles_create_save_copy_breach_and_delete()
    {
        using var handler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:5\r\n"),
        });
        using var service = new LocalPasswordVaultService(new AppPaths(Path.Combine(_temp.Path, "vm")), handler);

        string? copied = null;
        TimeSpan copiedTtl = TimeSpan.Zero;
        bool confirmDelete = false;
        var model = new PasswordVaultViewModel(service, _ => confirmDelete, (secret, ttl) =>
        {
            copied = secret;
            copiedTtl = ttl;
        });

        model.MasterPasswordInput = "AnaParola!2026";
        await model.UnlockOrCreateCommand.ExecuteAsync();
        model.IsUnlocked.ShouldBeTrue();
        model.MasterPasswordInput.ShouldBeEmpty();

        model.EditTitle = "GitHub";
        model.EditUsername = "msahin";
        await model.GeneratePasswordCommand.ExecuteAsync();
        model.EditPassword.Length.ShouldBe(20);
        await model.SaveEntryCommand.ExecuteAsync();

        model.Entries.Count.ShouldBe(1);
        model.SelectedEntry.ShouldNotBeNull();

        await model.CopyPasswordCommand.ExecuteAsync();
        copied.ShouldBe(model.EditPassword);
        copiedTtl.ShouldBe(TimeSpan.FromSeconds(30));

        await model.CheckSelectedEntryBreachCommand.ExecuteAsync();
        model.BreachResultLevel.ShouldBe("Safe");

        await model.DeleteEntryCommand.ExecuteAsync();
        model.Entries.Count.ShouldBe(1);

        confirmDelete = true;
        await model.DeleteEntryCommand.ExecuteAsync();
        model.Entries.ShouldBeEmpty();
    }

    [Fact]
    public void Main_window_switches_to_passwords_tab_on_sta_thread()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                using var vaultService = new LocalPasswordVaultService(new AppPaths(Path.Combine(_temp.Path, "sta")));
                var gateway = new DummyGateway();
                string regRoot = @"Software\KalkanTest-" + Guid.NewGuid().ToString("N");
                var models = new UiViewModels(
                    new MainViewModel(gateway, false, () => { }),
                    new ScanViewModel(new DummyScanRunner(), new DummyQuarantine()),
                    new QuarantineViewModel(new DummyQuarantine(), _ => false),
                    new SettingsViewModel(gateway, new RegistryIntegration(regRoot + @"\C", regRoot + @"\R"), @"C:\K\kalkan-ui.exe"),
                    Passwords: new PasswordVaultViewModel(vaultService, _ => false));
                WpfTestHost.EnsureResourcesLoaded();
                var window = new MainWindow(models, hideOnClose: false);
                window.ShowPasswordsTab();
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join(TimeSpan.FromSeconds(60)).ShouldBeTrue();

        failure.ShouldBeNull();
    }
}