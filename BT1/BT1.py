raw_logs = []
processed_logs = []

def import_and_clean(input_str: str) -> list:
    garbage_chars = "!@#$"
    removal_table = str.maketrans("", "", garbage_chars)
    cleaned_string = input_str.translate(removal_table)
    logs_list = [log.strip() for log in cleaned_string.split(";") if log.strip()] 

    return logs_list

def filter_logs() -> list:
    keywords = ["error", "critical"]
    filtered = [
        log
        for log in raw_logs
        if "error" in log.lower() or "critical" in log.lower()
    ]

    return filtered

def addresses(logs_to_mask: list) -> list:
    masked_list = []
    for log in logs_to_mask:
        words = log.split()
        masked_words = []
        for word in words:
            if word.count(".") == 3 and all(part.isdigit() for part in word.split(".")):
                ip_parts = word.split(".")
                ip_parts[2], ip_parts[3] = "*", "*"
                masked_ip = ".".join(ip_parts)
                masked_words.append(masked_ip)
            else:
                masked_words.append(word)
    
        masked_list.append(" ".join(masked_words))

    return masked_list

def main():
    global raw_logs, processed_logs

    while True:
        print("""
============= SECURITY LOG ANALYZER =============
1. Nhập và làm sạch dữ liệu Log thô
2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)
3. Mã hóa địa chỉ IP (Masking)
4. Đóng hệ thống
=================================================
""")
        choice = input("Chọn chức năng (1-4): ").strip()
        match choice:
            case "1":
                print("\n--- NẠP DỮ LIỆU LOG ---")
                user_input = input("Nhập chuỗi log thô (cách nhau bởi dấu ;): ")
                if not user_input.strip():
                    print("Dữ liệu nhập vào trống!")
                    continue

                cleaned_data = import_and_clean(user_input)
                raw_logs.extend(cleaned_data)
                print(f"Đã làm sạch và lưu {len(cleaned_data)} dòng log vào hệ thống.")
            
            case "2":
                print("\n--- LỌC CẢNH BÁO ---")
                if not raw_logs:
                    print(
                        "Chưa có dữ liệu log, vui lòng thực hiện chức năng 1."
                    )
                    continue

                processed_logs = filter_logs()
                total_found = len(processed_logs)

                print(f"Tìm thấy {total_found} cảnh báo nguy hiểm:")
                for log in processed_logs:
                    print(f"- {log}")
            
            case "3":
                print("\n--- MÃ HÓA IP ---")
                if not processed_logs:
                    print("Chưa có dữ liệu log đã lọc (processed_logs), vui lòng thực hiện chức năng 2 trước.")
                    continue

                safe_reports = addresses(processed_logs)

                print("Báo cáo log an toàn:")
                for index, log in enumerate(safe_reports, start=1):
                    print(f"{index}. {log}")
            
            case "4":
                print("Hệ thống đang đóng. Tạm biệt!")
                break

            case _:
                print("Lựa chọn không hợp lệ! Vui lòng nhập từ 1 đến 4.")
main()