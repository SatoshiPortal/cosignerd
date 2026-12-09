fn main() {
	println!("{}", serde_json::to_string_pretty(&snot_cosignerd::api::api_doc()).unwrap());
}
