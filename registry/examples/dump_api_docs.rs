fn main() {
	println!("{}", serde_json::to_string_pretty(&snot_registry::api::api_doc()).unwrap());
}
