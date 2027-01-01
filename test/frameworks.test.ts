import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { findEntrances } from "../src/entrances.ts";

async function list(files: Record<string, string>) {
  const root = await mkdtemp(join(tmpdir(), "rg-more-"));
  for (const [f, text] of Object.entries(files)) { await mkdir(dirname(join(root, f)), { recursive: true }); await writeFile(join(root, f), text); }
  const r = await findEntrances(root, () => false);
  assert.deepEqual(r.gaps, []);
  return { rows: Object.fromEntries(r.entrances.map((e) => [e.what, [...e.login].map((l) => l.replace(/ \(line \d+\)/, "")).join("; ")])), all: r.entrances, notes: r.notes.join("\n") };
}

test("Spring: annotations, the class and the central list of addresses", async () => {
  const { rows, all, notes } = await list({
    "src/A.java": `package a;
@RestController
@RequestMapping("/api/orders")
public class A {
  @GetMapping("/{id}")
  public Order one(@PathVariable Long id) { return repo.findById(id); }
  // @PreAuthorize("hasRole('X')")
  @DeleteMapping(value = "/{id}", produces = "text/plain")
  @PreAuthorize("hasRole('ADMIN')")
  public ResponseEntity<Map<String, Object>> drop(@PathVariable("id") long id) { repo.deleteById(id); return null; }
  @RequestMapping(path = "/old", method = RequestMethod.POST) public void old() { }
  private Order helper(Long id) { return null; }
}
@Controller class B { @PostMapping("/open/x") String x(Principal principal) { return "x"; } @GetMapping("/free") String y() { return "y"; } }
@FeignClient("other") interface Other { @GetMapping("/not-ours") String z(); }`,
    "src/Sec.java": `class Sec { @Bean SecurityFilterChain chain(HttpSecurity http) { http.authorizeHttpRequests(a -> a
      .requestMatchers("/open/**", "/free").permitAll()
      .requestMatchers(HttpMethod.POST, "/api/**").hasAnyRole("STAFF", "ADMIN")
      .anyRequest().authenticated()); return http.build(); } }`,
  });
  assert.deepEqual(rows, {
    "GET /api/orders/{id}": "login in Sec.java", "DELETE /api/orders/{id}": "PreAuthorize hasRole('ADMIN'); login in Sec.java", "POST /api/orders/old": "hasAnyRole STAFF, ADMIN in Sec.java",
    "POST /open/x": "Principal principal", "GET /free": "",
  });
  assert.deepEqual(all.find((e) => e.what.startsWith("DELETE"))!.ids, ["id"]);
  assert.match(notes, /Sec\.java sets the login for addresses in one place/);
});
test("Spring: several central lists are not guessed, and JAX-RS and Kotlin are read", async () => {
  const sec = (n: string) => `class ${n} { SecurityFilterChain c(HttpSecurity h) { h.authorizeHttpRequests(a -> a.anyRequest().authenticated()); } }`;
  const { rows, notes } = await list({
    "a/S1.java": sec("S1"), "a/S2.java": sec("S2"),
    "a/R.java": `@Path("/r")\n@RolesAllowed("user")\npublic class R {\n  @GET\n  @Path("/all")\n  public List<X> all() { return x; }\n  @POST\n  @PermitAll\n  public void add() { em.persist(x); }\n}`,
    "a/K.kt": `@RestController\n@RequestMapping("/k")\nclass K(val repo: Repo) {\n  @GetMapping("/{id}")\n  fun one(@PathVariable id: Long): Order = repo.find(id)\n  @PutMapping\n  @Secured("ROLE_ADMIN")\n  fun put(@RequestBody o: Order) {\n    repo.save(o)\n  }\n}`,
  });
  assert.deepEqual(rows, { "GET /r/all": "RolesAllowed user", "POST /r": "", "GET /k/{id}": "", "PUT /k": "Secured ROLE_ADMIN" });
  assert.match(notes, /in more than one place/);
});
test("ASP.NET: attributes, a base class, minimal APIs and Razor Pages", async () => {
  const { rows } = await list({
    "Base.cs": `[Authorize] public abstract class SafeController : Controller { }`,
    "C.cs": `namespace X;
[ApiController, Route("api/[controller]")]
public class OrdersController(AppDb db) : ControllerBase {
  [HttpGet("{id:int}")] public async Task<IActionResult> Get(int id) => Ok(await db.Orders.FindAsync(id));
  [HttpDelete("{id}"), Authorize(Roles = "Admin")]
  public async Task<IActionResult> Delete(int id) { await db.SaveChangesAsync(); return Ok(); }
  [NonAction] public IActionResult No() { return Ok(); }
}
public class HomeController : SafeController {
  public IActionResult Index() { return View(); }
  [AllowAnonymous]
  public IActionResult About() { return View(); }
  private IActionResult Hidden() { return View(); }
}`,
    "Pages/Edit.cshtml.cs": `[Authorize(Policy = "Edit")] public class EditModel : PageModel { public void OnGet(int id) { } public IActionResult OnPostSave() { db.SaveChanges(); return Page(); } }`,
    "Program.cs": `var admin = app.MapGroup("/admin").RequireAuthorization("Admins");
admin.MapPost("/users/{id}", (int id) => { db.SaveChanges(); return Results.Ok(); });
app.MapGet("/free", () => "x");
app.MapGet("/me", Me).RequireAuthorization();`,
  });
  assert.deepEqual(rows, {
    "GET /api/Orders/{id:int}": "", "DELETE /api/Orders/{id}": "Authorize Roles = Admin", "ANY /Home/Index": "Authorize", "ANY /Home/About": "",
    "GET /Edit": "Authorize Policy = Edit", "POST /Edit?handler=Save": "Authorize Policy = Edit", "POST /admin/users/{id}": "RequireAuthorization Admins", "GET /free": "", "GET /me": "RequireAuthorization",
  });
  assert.equal((await list({ "C.cs": "public class AController : Controller { public IActionResult X() { return View(); } }", "Startup.cs": "options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();" })).rows["ANY /A/X"], "FallbackPolicy in Startup.cs");
});
test("Rails: before_action with its exceptions, also from the class above", async () => {
  const { rows } = await list({
    "app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\nend\n",
    "app/controllers/orders_controller.rb": `class OrdersController < ApplicationController
  skip_before_action :authenticate_user!, only: [:index]
  before_action :require_admin,
    only: %i[destroy]
  before_action :set_order, except: [:index]
  def index
    @orders = Order.all
  end
  def show; end
  def destroy
    if params[:id]
      @order.destroy
    end
  end
  private
  def set_order
    @order = Order.find(params[:id])
  end
end
`,
    "app/controllers/open_controller.rb": "class OpenController < ActionController::Base\n  # before_action :authenticate_user!\n  def create\n    User.create!(params[:user])\n  end\nend\n",
  });
  assert.deepEqual(rows, { "GET /orders#index": "", "GET /orders#show": "authenticate_user! in application_controller.rb", "DELETE /orders#destroy": "authenticate_user! in application_controller.rb; require_admin", "POST /open#create": "" });
});
test("Go: middleware counts for its own group, and only from where it was added", async () => {
  const { rows } = await list({
    "gin.go": `package m
import "github.com/gin-gonic/gin"
func Routes(r *gin.Engine) {
	r.GET("/free/:id", show)
	admin := r.Group("/admin", AuthRequired())
	admin.DELETE("/users/:id", RequireRole("x"), drop)
	{
		v1 := r.Group("/v1")
		v1.GET("/early", show)
		v1.Use(AuthRequired())
		v1.POST("/late", func(c *gin.Context) { db.Create(&x) })
	}
}
func show(c *gin.Context) { c.Param("id") }
func drop(c *gin.Context) { db.Delete(&x) }
func AuthRequired() gin.HandlerFunc { return nil }
`,
    "chi.go": `package m
import ("net/http"; "github.com/go-chi/chi/v5")
func R(r chi.Router) {
	r.Get("/open", h)
	r.Route("/api", func(r chi.Router) {
		r.Use(requireLogin)
		r.Post("/x/{id}", h)
	})
	r.With(requireLogin).Get("/with", h)
	http.Get("/no-route")
}
func h(w http.ResponseWriter, r *http.Request) {}
`,
    "std.go": `package m
import "net/http"
func S(mux *http.ServeMux) {
	mux.HandleFunc("POST /save/{id}", save)
	mux.Handle("/wrapped", requireLogin(http.HandlerFunc(save)))
}
func save(w http.ResponseWriter, r *http.Request) { db.Exec("delete from x where id=1") }
`,
  });
  assert.deepEqual(rows, {
    "GET /free/:id": "", "DELETE /admin/users/:id": "RequireRole; AuthRequired", "GET /v1/early": "", "POST /v1/late": "AuthRequired",
    "GET /open": "", "POST /api/x/{id}": "requireLogin", "GET /with": "requireLogin", "POST /save/{id}": "", "ANY /wrapped": "requireLogin",
  });
});
test("Go: a router that is handed to another file keeps its address and its checks", async () => {
  const { rows } = await list({
    "main.go": `package main\nimport "github.com/gin-gonic/gin"\nfunc main() {\n  r := gin.Default()\n  v1 := r.Group("/api")\n  v1.Use(AuthMiddleware(false))\n  users.Open(v1.Group("/users"))\n  v1.Use(AuthMiddleware(true))\n  users.Closed(v1.Group("/user"))\n}`,
    "users/r.go": `package users\nimport "github.com/gin-gonic/gin"\nfunc Open(router *gin.RouterGroup) {\n  router.POST("/login", Login)\n}\nfunc Closed(router *gin.RouterGroup) {\n  router.PUT("/", Update)\n}\nfunc AuthMiddleware(hard bool) gin.HandlerFunc {\n  return nil\n}`,
  });
  assert.deepEqual(rows, { "POST /api/users/login": "", "PUT /api/user": "AuthMiddleware" });
});
test("gRPC services are named as not listed", async () => {
  assert.match((await list({ "Program.cs": "app.MapGrpcService<OrderService>();" })).notes, /Program\.cs offers services over gRPC/);
});

test("Actix: scopes, functions that add routes, wraps and parameters", async () => {
  const { rows, all } = await list({
    "src/main.rs": `use actix_web::{web, App};
mod shop;
// .wrap(from_fn(require_login)) in a comment { does not count
fn main() { let c = '{'; let t = r#"a " { b"#; let s: &'static str = "two
lines {"; HttpServer::new(move || App::new().wrap(Logger::default()).route("/health", web::get().to(health))
  .service(web::scope("/admin").wrap(HttpAuthentication::bearer(check)).route("/users/{id}", web::delete().to(shop::drop_user)).service(web::resource("/all").route(web::get().to(shop::all))))
  .service(web::scope("/api").configure(shop::config)).service(login).configure(|cfg| { cfg.service(web::scope("/in").service(shop::inner)); })) }
async fn health() -> String { String::new() }
#[post("/login")] async fn login(f: web::Form<Login>) -> String { String::new() }
#[cfg(test)] mod tests { #[get("/only-in-test")] async fn t() {} }`,
    "src/shop.rs": `use actix_web::web;
pub fn config(cfg: &mut web::ServiceConfig) { cfg.service((list_items, save_item)).service(web::resource("/r").get(all).post(maybe)); }
#[get("/items")] async fn list_items() -> String { String::new() }
#[post("/items", wrap = "from_fn(require_login)")] async fn save_item(db: web::Data<Db>) -> String { String::new() }
#[put("/inner/{id}")] async fn inner(me: Person, id: web::Path<i32>) -> String { String::new() }
pub async fn drop_user(path: web::Path<i32>) -> String { String::new() }
pub async fn all() -> String { String::new() }
async fn maybe(me: Option<Person>) -> String { String::new() }
impl FromRequest for Person { fn from_request(req: &HttpRequest, _: &mut Payload) -> Self::Future { let t = req.headers().get(header::AUTHORIZATION); todo() } }`,
  });
  assert.deepEqual(rows, {
    "GET /health": "", "DELETE /admin/users/{id}": "HttpAuthentication", "GET /admin/all": "HttpAuthentication", "GET /api/items": "", "POST /api/items": "require_login",
    "GET /api/r": "", "POST /api/r": "", "POST /login": "", "PUT /in/inner/{id}": "parameter Person",
  });
  const drop = all.find((e) => e.what.startsWith("DELETE"))!;
  assert.deepEqual([drop.file, drop.line, drop.changes, drop.ids], ["src/shop.rs", 6, true, ["id"]]);
});
test("Axum: a layer only counts for the routes above it, also over files and variables", async () => {
  const { rows } = await list({
    "src/main.rs": `use axum::{Router, routing::{get, post}};
async fn main() {
  let auth = middleware::from_fn_with_state(state.clone(), require_user);
  let inside = Router::new().route("/me", get(me).put(save_me)).route_layer(auth).route("/open", get(open));
  let mut app = Router::new().nest("/api", inside).nest("/orders", orders::router()).merge(users::router().layer(from_fn(require_admin)));
  app = app.route("/inline/:id", post(|Path(id): Path<i32>| async move { delete_it(id).await })).fallback(open);
  axum::serve(l, app).await;
}
async fn me() {} async fn save_me() {} async fn open() {}`,
    "src/orders.rs": `use axum::Router;
pub fn router() -> Router<App> { Router::new().route("/", get(index)).route("/{id}", get(show).delete(remove).layer(RequireAuthorizationLayer::bearer("x"))) }
async fn index(claims: Claims) {} async fn show() {} async fn remove() {}`,
    "src/users/mod.rs": `use axum::Router;
pub fn router() -> Router<App> { Router::new().route("/users", get(index)) }
async fn index() {}`,
  });
  assert.deepEqual(rows, {
    "GET /api/me": "require_user", "PUT /api/me": "require_user", "GET /api/open": "", "GET /orders": "parameter Claims", "GET /orders/{id}": "RequireAuthorizationLayer", "DELETE /orders/{id}": "RequireAuthorizationLayer",
    "GET /users": "require_admin", "POST /inline/:id": "",
  });
});
test("Rocket: mounts, lists of routes and guards, also those made by a macro", async () => {
  const { rows, notes } = await list({
    "src/main.rs": `#[macro_use] extern crate rocket;
pub use api::routes as api_routes;
#[launch] fn rocket() -> _ { rocket::build().mount("/", routes![index, admin]).mount([base, "/api"].concat(), api_routes()) }
#[get("/?<q>")] fn index(q: &str) -> String { String::new() }
#[get("/admin")] fn admin(_t: AdminToken) -> String { String::new() }
impl<'r> FromRequest<'r> for AdminToken { async fn from_request(r: &'r Request<'_>) -> Outcome<Self, ()> { let c = r.cookies().get("x"); decode_admin(c) } }
macro_rules! guards { ($n:ident) => { impl<'r> FromRequest<'r> for $n { async fn from_request(r: &'r Request<'_>) -> Outcome<Self, ()> { AdminToken::from_request(r).await } } } }
guards!(Boss);`,
    "src/api.rs": `pub fn routes() -> Vec<rocket::Route> { let mut all = routes![show]; all.append(&mut routes![drop_it]); all }
#[get("/x/<id>")] fn show(id: i32) -> String { String::new() }
#[delete("/x/<id>")] fn drop_it(id: i32, _b: Boss) -> String { String::new() }`,
    "src/w.rs": 'fn w() { let r = warp::path("x"); }',
  });
  assert.deepEqual(rows, { "GET /": "", "GET /admin": "parameter AdminToken", "GET /api/x/<id>": "", "DELETE /api/x/<id>": "parameter Boss" });
  assert.match(notes, /src\/w\.rs uses a Rust web framework whose addresses are not listed/);
});
