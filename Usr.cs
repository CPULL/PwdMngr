using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Identity;

namespace PwdMngr {
	public class Usr {
		public int Id { get; set; }
		[MaxLength(64)]
		public required string Name { get; set; }
		[MaxLength(64)]
		public required string Password { get; set; }
		public int Level { get; set; }


		private static readonly PasswordHasher<Usr> _hasher = new();

		/// <summary>Returns the BCrypt-style hash to store in the DB.</summary>
		public static string HashedPassword(string pwd) => _hasher.HashPassword(null!, pwd);

		/// <summary>Returns true when the plain-text matches the stored hash.</summary>
		public static bool Verify(Usr usr, string plainPwd) => _hasher.VerifyHashedPassword(usr, usr.Password, plainPwd) != PasswordVerificationResult.Failed;
	}
}
