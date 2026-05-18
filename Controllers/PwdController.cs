using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.EntityFrameworkCore;
using System.Security.Cryptography;
using System.Text;

namespace PwdMngr;

// ── Filters ───────────────────────────────────────────────────────────────────

public class SessionAuthorizeAttribute : ActionFilterAttribute {
	internal const string SessionUserKey = "AuthUserId";

	public override void OnActionExecuting(ActionExecutingContext context) {
		var userId = context.HttpContext.Session.GetInt32(SessionUserKey);
		if (userId is null) {
			context.Result = new UnauthorizedObjectResult(new { message = "Not authenticated." });
			return;
		}
		base.OnActionExecuting(context);
	}
}

public class RequireLevelAttribute(params int[] allowedLevels) : ActionFilterAttribute {
	public override void OnActionExecuting(ActionExecutingContext context) {
		var userId = context.HttpContext.Session.GetInt32(SessionAuthorizeAttribute.SessionUserKey);
		if (userId is null) {
			context.Result = new UnauthorizedObjectResult(new { message = "Not authenticated." });
			return;
		}

		var db = context.HttpContext.RequestServices.GetRequiredService<PwdDbContext>();
		var user = db.Usrs.AsNoTracking().FirstOrDefault(u => u.Id == userId.Value);

		if (user is null || !allowedLevels.Contains(user.Level)) {
			context.Result = new ObjectResult(new { message = "Insufficient privileges." }) {
				StatusCode = StatusCodes.Status403Forbidden
			};
			return;
		}

		base.OnActionExecuting(context);
	}
}

// ── Records ───────────────────────────────────────────────────────────────────

public record LoginRequest(string Name, string Password);
public record CreateUsrRequest(int? Id, string Name, string Password, int Level);
public record ChangePasswordRequest(string OldPassword, string NewPassword, string ConfirmPassword);

// ── Controller ────────────────────────────────────────────────────────────────

[ApiController]
[Route("api")]
public class AppController(PwdDbContext db, IConfiguration config) : ControllerBase {
  private const string SessionUserKey = SessionAuthorizeAttribute.SessionUserKey;

  private byte[] GetKey() {
    var raw = config["Encryption:Key"] ?? throw new InvalidOperationException("Encryption:Key not configured.");
    // derive a 32-byte key from the configured string via SHA-256
    return SHA256.HashData(Encoding.UTF8.GetBytes(raw));
  }

  private string Encrypt(string plain) {
    using var aes = Aes.Create();
    aes.Key = GetKey();
    aes.GenerateIV();
    using var enc = aes.CreateEncryptor();
    var plainBytes = Encoding.UTF8.GetBytes(plain);
    var cipher = enc.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
    // store IV + cipher as Base64
    var result = new byte[aes.IV.Length + cipher.Length];
    aes.IV.CopyTo(result, 0);
    cipher.CopyTo(result, aes.IV.Length);
    return Convert.ToBase64String(result);
  }

  private string Decrypt(string cipherB64) {
    var data = Convert.FromBase64String(cipherB64);
    using var aes = Aes.Create();
    aes.Key = GetKey();
    var iv = data[..16];
    var cipher = data[16..];
    aes.IV = iv;
    using var dec = aes.CreateDecryptor();
    var plain = dec.TransformFinalBlock(cipher, 0, cipher.Length);
    return Encoding.UTF8.GetString(plain);
  }

  // ════════════════════════════════════════════════════════
  //  AUTH  —  no session required
  // ════════════════════════════════════════════════════════

  // POST api/auth/login
  [HttpPost("auth/login")]
	public async Task<IActionResult> Login([FromBody] LoginRequest req) {
		if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.Password))
			return BadRequest(new { message = "Username and password are required." });

		var user = await db.Usrs.FirstOrDefaultAsync(u => u.Name.ToLower() == req.Name.ToLower());

		if (user is null || !Usr.Verify(user, req.Password))
			return Unauthorized(new { message = "Invalid username or password." });

		HttpContext.Session.SetInt32(SessionUserKey, user.Id);
		return Ok(new { message = "Authenticated.", level = user.Level });
	}

	// POST api/auth/logout
	[HttpPost("auth/logout")]
	public IActionResult Logout() {
		HttpContext.Session.Clear();
		return Ok();
	}

	// GET api/auth/me
	[HttpGet("auth/me")]
	public IActionResult Me() {
		var userId = HttpContext.Session.GetInt32(SessionUserKey);
		if (userId is null) return Unauthorized();
		return Ok(new { userId });
	}

	// POST api/auth/changepassword
	[HttpPost("auth/changepassword")]
	[SessionAuthorize]
	public async Task<IActionResult> ChangePassword([FromBody] ChangePasswordRequest req) {
		var userId = HttpContext.Session.GetInt32(SessionUserKey)!.Value;
		var user   = await db.Usrs.FindAsync(userId);
		if (user is null) return Unauthorized();

		if (!Usr.Verify(user, req.OldPassword))
			return BadRequest(new { message = "La password attuale non è corretta." });

		var err = ValidatePassword(req.NewPassword);
		if (err is not null) return BadRequest(new { message = err });

		if (req.NewPassword != req.ConfirmPassword)
			return BadRequest(new { message = "Le nuove password non coincidono." });

		user.Password = Usr.HashedPassword(req.NewPassword);
		await db.SaveChangesAsync();
		return Ok(new { message = "Password aggiornata." });
	}

	private static string? ValidatePassword(string pwd) {
		if (pwd.Length < 12)                                return "La password deve essere lunga almeno 12 caratteri.";
		if (!pwd.Any(char.IsUpper))                         return "La password deve contenere almeno una lettera maiuscola.";
		if (!pwd.Any(char.IsLower))                         return "La password deve contenere almeno una lettera minuscola.";
		if (!pwd.Any(char.IsDigit))                         return "La password deve contenere almeno un numero.";
		if (!pwd.Any(c => !char.IsLetterOrDigit(c)))        return "La password deve contenere almeno un simbolo.";
		return null;
	}

	// ════════════════════════════════════════════════════════
	//  PWD  —  any authenticated user
	// ════════════════════════════════════════════════════════

	// GET api/pwd/GetAll
	[HttpGet("pwd/GetAll")]
	[SessionAuthorize]
	public IActionResult GetAllPwds() {
    var userId = HttpContext.Session.GetInt32(SessionUserKey)!.Value;
    var user = db.Usrs.AsNoTracking().First(u => u.Id == userId);
    var pwds = db.Pwds.Where(p => p.Level >= user.Level).OrderBy(p => p.Site).ToList();
    var result = pwds.Select(p => new {
      p.Id,
      p.Site,
      p.User,
      Password = Decrypt(p.Password),
      p.Notes,
      p.Level
    });
    return Ok(result);
	}

	// POST api/pwd/Create
	[HttpPost("pwd/Create")]
	[SessionAuthorize]
	public async Task<IActionResult> CreatePwd([FromBody] Pwd req) {
		if (string.IsNullOrWhiteSpace(req.Site) || string.IsNullOrWhiteSpace(req.Password))
			return BadRequest(new { message = "Site and password are required." });

		db.Pwds.Add(new Pwd {
			Site     = req.Site.Trim(),
			User     = (req.User ?? "").Trim(),
      Password = Encrypt(req.Password.Trim()),
      Notes    = req.Notes?.Trim(),
			Level    = req.Level
		});
		await db.SaveChangesAsync();
		return Ok(new { message = "Password saved." });
	}

	// PUT api/pwd/Update/{id}
	[HttpPut("pwd/Update/{id:int}")]
	[SessionAuthorize]
	public async Task<IActionResult> UpdatePwd(int id, [FromBody] Pwd req) {
		var pwd = await db.Pwds.FindAsync(id);
		if (pwd is null) return NotFound(new { message = "Entry not found." });

		if (string.IsNullOrWhiteSpace(req.Site) || string.IsNullOrWhiteSpace(req.Password))
			return BadRequest(new { message = "Site and password are required." });

		pwd.Site     = req.Site.Trim();
		pwd.User     = (req.User ?? "").Trim();
		pwd.Password = Encrypt(req.Password.Trim());
		pwd.Notes    = req.Notes?.Trim();
		pwd.Level    = req.Level;
		await db.SaveChangesAsync();
		return Ok(new { message = "Password updated." });
	}

	// DELETE api/pwd/Delete/{id}
	[HttpDelete("pwd/Delete/{id:int}")]
	[SessionAuthorize]
	public async Task<IActionResult> DeletePwd(int id) {
		var pwd = await db.Pwds.FindAsync(id);
		if (pwd is null) return NotFound(new { message = "Entry not found." });
		db.Pwds.Remove(pwd);
		await db.SaveChangesAsync();
		return Ok(new { message = "Password deleted." });
	}

	// ════════════════════════════════════════════════════════
	//  USR  —  level 0 or 1 only
	// ════════════════════════════════════════════════════════

	// GET api/usr/CanAccess
	[HttpGet("usr/CanAccess")]
	[RequireLevel(0, 1)]
	public IActionResult CanAccess() => Ok();

	// GET api/usr/GetAll
	[HttpGet("usr/GetAll")]
	[RequireLevel(0, 1)]
	public async Task<IActionResult> GetAllUsrs() {
		var users = await db.Usrs
				.AsNoTracking()
				.OrderBy(u => u.Level).ThenBy(u => u.Name)
				.Select(u => new { u.Id, u.Name, u.Level })
				.ToListAsync();

		return Ok(users);
	}

	// POST api/usr/Create
	[HttpPost("usr/Create")]
	[RequireLevel(0, 1)]
	public async Task<IActionResult> CreateUsr([FromBody] CreateUsrRequest req) {
		if (string.IsNullOrWhiteSpace(req.Name) || (string.IsNullOrWhiteSpace(req.Password) && (req.Id??0)==0))
			return BadRequest(new { message = "Name and password are required." });
		
		if ((req.Id ?? 0) == 0 && await db.Usrs.AnyAsync(u => u.Name == req.Name))
			return Conflict(new { message = $"Username \"{req.Name}\" already exists." });

		var usr = await db.Usrs.FirstOrDefaultAsync(u => u.Id == req.Id);
		if (usr != null) {
			usr.Name = req.Name;
			if (!string.IsNullOrWhiteSpace(req.Password)) usr.Password = Usr.HashedPassword(req.Password);
			usr.Level = req.Level;
			db.Usrs.Update(usr);
		}
		else {
			db.Usrs.Add(new Usr {
				Name = req.Name.Trim(),
				Password = Usr.HashedPassword(req.Password),
				Level = req.Level
			});
		}
		await db.SaveChangesAsync();

		return Ok(new { message = "User created." });
	}

	// DELETE api/usr/Delete/{id}
	[HttpDelete("usr/Delete/{id:int}")]
	[RequireLevel(0, 1)]
	public async Task<IActionResult> DeleteUsr(int id) {
		var user = await db.Usrs.FindAsync(id);
		if (user is null)
			return NotFound(new { message = "User not found." });

		var adminCount = await db.Usrs.CountAsync(u => u.Level == 0);
		if (user.Level == 0 && adminCount <= 1)
			return BadRequest(new { message = "Cannot delete the last admin user." });

		db.Usrs.Remove(user);
		await db.SaveChangesAsync();

		return Ok(new { message = "User deleted." });
	}
}