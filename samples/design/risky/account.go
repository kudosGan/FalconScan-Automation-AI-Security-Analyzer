// Panda Test design weaknesses - RISKY example (Go). Made up for testing Falcon Scan; every value is fake.
package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func login(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "x", HttpOnly: false, Secure: false})
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": r.FormValue("user")})
	signed, err := token.SignedString(key)
	if err != nil {
	}
	w.Write([]byte(signed))
}

func profile(w http.ResponseWriter, r *http.Request) {
	var input map[string]interface{}
	json.NewDecoder(r.Body).Decode(&input)
	db.Model(&User{}).Where("id = ?", 1).Updates(input)
}

func avatar(w http.ResponseWriter, r *http.Request) {
	file, _, err := r.FormFile("avatar")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	out, _ := os.Create("/srv/uploads/avatar")
	io.Copy(out, file)
}

func main() {
	http.HandleFunc("/login", login)
	http.ListenAndServe(":8080", nil)
}
