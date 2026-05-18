using Microsoft.EntityFrameworkCore;
using PwdMngr;
using System.Security.Cryptography;
using System.Text;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddDbContext<PwdDbContext>(options =>
    options.UseSqlite("Data Source=c:\\Databases\\PwdMngr.db"));

builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();

// Session-based auth (no external packages needed)
builder.Services.AddDataProtection();
builder.Services.AddDistributedMemoryCache();
builder.Services.AddSession(options => {
  options.Cookie.HttpOnly = true;
  options.Cookie.IsEssential = true;
  options.IdleTimeout = TimeSpan.FromMinutes(30);
});

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
  var db = scope.ServiceProvider.GetRequiredService<PwdDbContext>();
  var config = scope.ServiceProvider.GetRequiredService<IConfiguration>();
  db.Database.Migrate();

  // ── superuser seed ────────────────────────────────────
  const string superUserName = "SuperUser";
  const string superUserPassword = "sUP99#Er/.(_).\\";

  if (!db.Usrs.Any(u => u.Name == superUserName))
  {
    db.Usrs.Add(new Usr
    {
      Name = superUserName,
      Password = Usr.HashedPassword(superUserPassword),
      Level = 0
    });
    db.SaveChanges();
  }

  // ── one-time encryption of plain-text passwords ───────
  static byte[] DeriveKey(string raw) => SHA256.HashData(Encoding.UTF8.GetBytes(raw));

  static string Encrypt(byte[] key, string plain)
  {
    using var aes = Aes.Create();
    aes.Key = key;
    aes.GenerateIV();
    using var enc = aes.CreateEncryptor();
    var plainBytes = Encoding.UTF8.GetBytes(plain);
    var cipher = enc.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
    var result = new byte[aes.IV.Length + cipher.Length];
    aes.IV.CopyTo(result, 0);
    cipher.CopyTo(result, aes.IV.Length);
    return Convert.ToBase64String(result);
  }

  static bool IsEncrypted(string value)
  {
    if (value.Length < 24) return false;
    try { return Convert.FromBase64String(value).Length >= 17; }
    catch { return false; }
  }

  var encKey = DeriveKey(config["Encryption:Key"]
    ?? throw new InvalidOperationException("Encryption:Key not configured."));
  var allPwds = db.Pwds.ToList();
  var changed = false;

  foreach (var pwd in allPwds)
  {
    if (!IsEncrypted(pwd.Password))
    {
      pwd.Password = Encrypt(encKey, pwd.Password);
      changed = true;
    }
  }
  if (changed) db.SaveChanges();
}

app.UsePathBase("/PwdMngr");
app.UseHttpsRedirection();
app.UseDefaultFiles();
app.UseStaticFiles();
app.UseSession();          // must be before UseRouting
app.UseRouting();
app.UseAuthorization();
app.MapControllers();

app.Run();