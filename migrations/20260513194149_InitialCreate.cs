using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PwdMngr.Migrations {
	/// <inheritdoc />
	public partial class InitialCreate : Migration {
		/// <inheritdoc />
		protected override void Up(MigrationBuilder migrationBuilder) {
			migrationBuilder.CreateTable(
				name: "Usrs",
				columns: table => new {
					Id       = table.Column<int>(type: "INTEGER", nullable: false)
						.Annotation("Sqlite:Autoincrement", true),
					Name     = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
					Password = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
					Level    = table.Column<int>(type: "INTEGER", nullable: false)
				},
				constraints: table => {
					table.PrimaryKey("PK_Usrs", x => x.Id);
				});

			migrationBuilder.CreateTable(
				name: "Pwds",
				columns: table => new {
					Id       = table.Column<int>(type: "INTEGER", nullable: false)
						.Annotation("Sqlite:Autoincrement", true),
					Site     = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
					User     = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
					Password = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
					Notes    = table.Column<string>(type: "TEXT", maxLength: 256, nullable: true),
					Level    = table.Column<int>(type: "INTEGER", nullable: false)
				},
				constraints: table => {
					table.PrimaryKey("PK_Pwds", x => x.Id);
				});
		}

		/// <inheritdoc />
		protected override void Down(MigrationBuilder migrationBuilder) {
			migrationBuilder.DropTable(name: "Pwds");
			migrationBuilder.DropTable(name: "Usrs");
		}
	}
}
