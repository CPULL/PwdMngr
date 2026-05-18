using System.ComponentModel.DataAnnotations;

namespace PwdMngr {
	public class Pwd {
		public int Id { get; set; }

		[MaxLength(256)]
		public required string Site { get; set; }
		[MaxLength(128)]
		public required string User { get; set; }
		[MaxLength(128)]
		public required string Password { get; set; }
		[MaxLength(256)]
		public string? Notes { get; set; }
		public int Level { get; set; }
	}
}
